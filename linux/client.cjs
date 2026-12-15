// Security core of the Osted Linux app: the same rules as desktop/core (Rust).
//
// - The device key (Ed25519) is created once and kept encrypted by the system
//   secret store (Electron safeStorage: GNOME Keyring / KWallet).
// - Every API request carries a DPoP proof signed with it (RFC 9449), so a
//   copied token is useless on another machine.
// - The access token lives only in this (main) process's memory; the refresh
//   token only in the encrypted store. Neither is ever handed to the web UI.
// - Refreshes are serialised so token rotation never races.
"use strict";

const crypto = require("node:crypto");

const KEY_DEVICE = "device-key";
const KEY_REFRESH = "refresh-token";
// This session's key for end-to-end encrypted messages (made by the UI's WebCrypto).
const KEY_MESSAGES = "message-key";
const ACCESS_TTL = 9 * 60; // seconds; the server issues 10-minute tokens
const TIMEOUT_MS = 15_000;
const UPLOAD_TIMEOUT_MS = 300_000;

class LoggedOut extends Error {
  constructor() {
    super("not logged in");
  }
}

/** The password was right; the account also needs a code from the authenticator app. */
class TotpRequired extends Error {
  constructor() {
    super("totp required");
  }
}


const b64u = (buf) => Buffer.from(buf).toString("base64url");

// ---------------------------------------------------------------- request validation

/** The web UI may only reach API paths under /v1/, with a conservative character set. */
function validatePath(path) {
  return (
    typeof path === "string" &&
    path.startsWith("/v1/") &&
    path.length <= 512 &&
    !path.includes("..") &&
    !path.includes("//") &&
    /^[A-Za-z0-9/\-_.@?=&%]+$/.test(path)
  );
}

const METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

/** Only http(s) and mailto links may be opened outside the app. */
function validateExternalUrl(url) {
  if (typeof url !== "string" || url.length > 2048 || /[\s\p{Cc}]/u.test(url)) return false;
  const lower = url.toLowerCase();
  return lower.startsWith("https://") || lower.startsWith("http://") || lower.startsWith("mailto:");
}

// ---------------------------------------------------------------- device key / DPoP

class DeviceKey {
  constructor(privateKey) {
    this.key = privateKey;
    this.x = crypto.createPublicKey(privateKey).export({ format: "jwk" }).x;
  }

  static loadOrCreate(store) {
    const saved = store.get(KEY_DEVICE);
    if (saved) {
      return new DeviceKey(crypto.createPrivateKey({ key: Buffer.from(saved, "base64"), format: "der", type: "pkcs8" }));
    }
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    store.set(KEY_DEVICE, privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"));
    return new DeviceKey(privateKey);
  }

  /** A fresh single-use proof for (method, url), bound to `access` when given. */
  proof(method, url, access, iat) {
    const header = { typ: "dpop+jwt", alg: "EdDSA", jwk: { kty: "OKP", crv: "Ed25519", x: this.x } };
    const claims = { htm: method, htu: url, iat, jti: crypto.randomUUID() };
    if (access) claims.ath = b64u(crypto.createHash("sha256").update(access).digest());
    const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
    return `${input}.${b64u(crypto.sign(null, Buffer.from(input), this.key))}`;
  }
}

// ---------------------------------------------------------------- session client

class Client {
  /** @param {string} base  @param {{get(k:string):string|null,set(k:string,v:string):void,delete(k:string):void}} store */
  constructor(base, store) {
    this.base = base.replace(/\/+$/, "");
    this.store = store;
    this.key = DeviceKey.loadOrCreate(store);
    this.access = null;
    this.accessObtained = 0;
    this.identity = null;
    this.refreshing = null; // the refresh in flight, shared by everyone waiting
    // Seconds to add to this PC's clock to match the server's. A wrong PC clock
    // would otherwise make every proof look stale (the server allows 1 minute).
    this.clockSkew = 0;
  }

  now() {
    return Math.floor(Date.now() / 1000) + this.clockSkew;
  }

  url(path) {
    return this.base + path;
  }

  htu(path) {
    return this.url(path.split("?")[0]);
  }

  /** Learns the server's time from its Date header. Returns true if it changed a lot. */
  syncClock(res) {
    const d = Date.parse(res.headers.get("date") ?? "");
    if (Number.isNaN(d)) return false;
    const skew = Math.round((d - Date.now()) / 1000);
    if (Math.abs(skew - this.clockSkew) < 20) return false;
    this.clockSkew = skew;
    return true;
  }

  async fetch(path, init, timeout = TIMEOUT_MS) {
    const res = await fetch(this.url(path), { ...init, redirect: "manual", signal: AbortSignal.timeout(timeout) });
    return res;
  }

  /** POST with a DPoP proof; retried once if the PC clock turned out to be wrong. */
  async proofPost(path, payload, accessForAth) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const res = await this.fetch(path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          DPoP: this.key.proof("POST", this.htu(path), accessForAth, this.now()),
        },
        body: JSON.stringify(payload),
      });
      if ((res.status === 400 || res.status === 401) && attempt === 0 && this.syncClock(res)) continue;
      this.syncClock(res);
      return res;
    }
    throw new Error("unreachable");
  }

  async register(username, email, password) {
    const res = await this.fetch("/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, email, password, password_v: 2 }),
    });
    if (!res.ok) throw await apiError(res);
  }

  /** `password` is the prehash made by the UI (desktop/src/password.ts), never the password itself. */
  async login(email, password, device, totp) {
    const body = { email, password, password_v: 2, device_name: device };
    if (totp) body.totp = totp;
    const res = await this.proofPost("/v1/auth/login", body);
    if (!res.ok) throw await apiError(res);
    return this.accept(await res.json());
  }

  accept(pair) {
    this.store.set(KEY_REFRESH, pair.refresh_token);
    this.access = pair.access_token;
    this.accessObtained = this.now();
    this.identity = { user_id: pair.user_id, session_id: pair.session_id };
    return this.identity;
  }

  clear() {
    this.access = null;
    this.identity = null;
    this.store.delete(KEY_REFRESH);
    this.store.delete(KEY_MESSAGES); // belongs to the session that just ended
  }

  messageKey() {
    return this.store.get(KEY_MESSAGES) ?? null;
  }

  setMessageKey(value) {
    if (typeof value !== "string" || !value || value.length > 4096 || !/^[A-Za-z0-9+/=\-_:,{}" ]+$/.test(value)) {
      throw new Error("chave inválida");
    }
    this.store.set(KEY_MESSAGES, value);
  }

  /** Restores a session from the encrypted store at startup. */
  resume() {
    return this.refresh();
  }

  refresh() {
    if (!this.refreshing) {
      this.refreshing = this.doRefresh().finally(() => {
        this.refreshing = null;
      });
    }
    return this.refreshing;
  }

  async doRefresh() {
    const refresh = this.store.get(KEY_REFRESH);
    if (!refresh) throw new LoggedOut();
    const res = await this.proofPost("/v1/auth/refresh", { refresh_token: refresh });
    if (res.ok) return this.accept(await res.json());
    if (res.status === 401) {
      this.clear();
      throw new LoggedOut();
    }
    throw await apiError(res);
  }

  /** Current access token, refreshed first when close to expiry. */
  async token(force) {
    const fresh = this.access && this.now() - this.accessObtained < ACCESS_TTL;
    if (force || !fresh) await this.refresh();
    if (!this.access) throw new LoggedOut();
    return this.access;
  }

  /** Authenticated API call on behalf of the UI. Retries once after a refresh on 401. */
  async request(method, path, body, raw) {
    if (!validatePath(path) || !METHODS.has(method)) throw new Error("invalid request path");
    let refreshed = false;
    let clockRetried = false;
    for (;;) {
      const access = await this.token(false);
      const headers = {
        Authorization: `DPoP ${access}`,
        DPoP: this.key.proof(method, this.htu(path), access, this.now()),
      };
      let payload;
      if (raw) {
        headers["Content-Type"] = "application/octet-stream";
        payload = raw;
      } else if (body !== undefined && body !== null) {
        headers["Content-Type"] = "application/json";
        payload = JSON.stringify(body);
      }
      const res = await this.fetch(path, { method, headers, body: payload }, raw ? UPLOAD_TIMEOUT_MS : TIMEOUT_MS);
      if (res.status === 401) {
        if (this.syncClock(res) && !clockRetried) {
          clockRetried = true; // the proof looked stale only because the PC clock is off
          continue;
        }
        if (!refreshed) {
          refreshed = true;
          await this.token(true);
          continue;
        }
        // The refresh just succeeded, so the session is alive: a second 401 is a
        // passing hiccup, not a logout. Keep the saved session.
        throw new Error("o servidor recusou o pedido agora; tente de novo");
      }
      this.syncClock(res);
      const text = await res.text();
      let parsed = null;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        parsed = null;
      }
      return { status: res.status, body: parsed };
    }
  }

  /** Sends raw bytes (avatar or attachment); `max` is checked before anything leaves the PC. */
  async upload(method, path, bytes, max) {
    if (bytes.byteLength > max) throw new Error(`arquivo grande demais: até ${Math.floor(max / (1024 * 1024))} MB`);
    return this.request(method, path, null, bytes);
  }

  async logout() {
    try {
      await this.request("POST", "/v1/auth/logout", null);
    } catch {
      /* logging out locally is what matters */
    }
    this.clear();
  }
}

async function apiError(res) {
  let msg = `erro ${res.status}`;
  try {
    const b = await res.json();
    if (b && b.error === "totp_required") return new TotpRequired();
    if (b && typeof b.message === "string") msg = b.message;
  } catch {
    /* keep the generic message */
  }
  return new Error(msg);
}

module.exports = { Client, DeviceKey, LoggedOut, TotpRequired, validatePath, validateExternalUrl };
