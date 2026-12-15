/**
 * Account identity: one ECDSA P-256 key per account that vouches for each of
 * its devices (server side: server/internal/api/identity_handlers.go).
 *
 * - A device is trusted only if the account identity signed it (its "cert").
 * - The identity private key lives only on the account's own devices, plus one
 *   copy encrypted with the recovery code the person writes down.
 * - A new device gets the identity from an existing device (approval) or from
 *   the recovery code. The server only passes encrypted blobs around.
 * - Every app remembers the identity it first saw for each person (pins). If the
 *   server ever hands out a different one, the app stops trusting that person's
 *   devices until the user confirms the change.
 * - A pin is only what the server said the first time. Once the user compares
 *   codes with the person (profile or call), the pin is marked as verified.
 */
import { b64, unb64 } from "./bytes";

const enc = new TextEncoder();
const EC = { name: "ECDSA", namedCurve: "P-256" } as const;
const SIG = { name: "ECDSA", hash: "SHA-256" } as const;

/** The public part of a device, as the server lists it. */
export type DeviceInfo = {
  session_id: string;
  user_id: string;
  public_key: string; // ECDH, for message keys
  sign_key: string; // ECDSA, signs messages and call keys
  cert: string; // identity signature over the line below; "" = not approved
  cert_at: number;
  identity: string; // the account's identity key, as the server says
};

export const certMessage = (uid: string, sid: string, pk: string, sk: string, at: number) =>
  `osted device v1|${uid}|${sid}|${pk}|${sk}|${at}`;

export async function newSigningPair(): Promise<{ pkcs8: string; pub: string }> {
  const pair = (await crypto.subtle.generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
  return {
    pkcs8: b64(await crypto.subtle.exportKey("pkcs8", pair.privateKey)),
    pub: b64(await crypto.subtle.exportKey("raw", pair.publicKey)),
  };
}

export const importSigner = (pkcs8: string) => crypto.subtle.importKey("pkcs8", unb64(pkcs8), EC, false, ["sign"]);

/** WebCrypto signs as r||s (64 bytes), the same format the server checks. */
export async function sign(key: CryptoKey, msg: string): Promise<string> {
  return b64(await crypto.subtle.sign(SIG, key, enc.encode(msg)));
}

const verifiers = new Map<string, Promise<CryptoKey>>();

export async function verify(pubB64: string, msg: string, sigB64: string): Promise<boolean> {
  try {
    let k = verifiers.get(pubB64);
    if (!k) {
      k = crypto.subtle.importKey("raw", unb64(pubB64), EC, false, ["verify"]);
      verifiers.set(pubB64, k);
      k.catch(() => verifiers.delete(pubB64));
    }
    return await crypto.subtle.verify(SIG, await k, unb64(sigB64), enc.encode(msg));
  } catch {
    return false;
  }
}

/** The public key that belongs to a private one (to check an identity we received). */
export async function publicOf(pkcs8: string): Promise<string> {
  const k = await crypto.subtle.importKey("pkcs8", unb64(pkcs8), EC, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", k);
  const x = unb64(jwk.x!.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (jwk.x!.length % 4)) % 4));
  const y = unb64(jwk.y!.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (jwk.y!.length % 4)) % 4));
  const raw = new Uint8Array(65);
  raw[0] = 4;
  raw.set(x, 1);
  raw.set(y, 33);
  return b64(raw);
}

/** Checks that a device was signed by the identity it claims. */
export function certValid(d: Pick<DeviceInfo, "user_id" | "session_id" | "public_key" | "sign_key" | "cert" | "cert_at" | "identity">) {
  if (!d.cert || !d.identity) return Promise.resolve(false);
  return verify(d.identity, certMessage(d.user_id, d.session_id, d.public_key, d.sign_key, d.cert_at), d.cert);
}

// ---------------------------------------------------------------- short codes for people to compare

async function digest(s: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}

function digits(h: Uint8Array, groups: number, size: number): string {
  const mod = 10 ** size;
  const out: string[] = [];
  for (let i = 0; i < groups; i++) {
    const n = ((h[i * 3] << 16) | (h[i * 3 + 1] << 8) | h[i * 3 + 2]) % mod;
    out.push(String(n).padStart(size, "0"));
  }
  return out.join(" ");
}

/** Shown on the new device and on the device approving it. Different = someone else's device. */
export async function approvalCode(pk: string, sk: string): Promise<string> {
  return digits(await digest(`osted approve v1|${pk}|${sk}`), 2, 3);
}

/** A person's identity as numbers, to compare in person or on a call. */
export async function identityCode(pub: string): Promise<string> {
  return digits(await digest(`osted identity v1|${pub}`), 5, 4);
}

// ---------------------------------------------------------------- recovery code

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32: no I, L, O, U

export function newRecoveryCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(20)); // 160 bits
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return out.match(/.{4}/g)!.join("-");
}

/** Accepts lower case, spaces and the letters people confuse with digits. */
export function normalizeRecoveryCode(s: string): string {
  return s
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");
}

async function recoveryKey(code: string, salt: Uint8Array<ArrayBuffer>, uid: string) {
  const base = await crypto.subtle.importKey("raw", enc.encode(normalizeRecoveryCode(code) + "|" + uid), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 600_000 }, base, { name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function sealWithRecovery(identityPkcs8: string, code: string, uid: string): Promise<{ blob: string; salt: string }> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await recoveryKey(code, salt, uid);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(`osted recovery v1|${uid}`) }, key, unb64(identityPkcs8)),
  );
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return { blob: b64(out), salt: b64(salt) };
}

/** Returns the identity private key, or null when the code is wrong. */
export async function openWithRecovery(blob: string, salt: string, code: string, uid: string): Promise<string | null> {
  try {
    const key = await recoveryKey(code, unb64(salt), uid);
    const data = unb64(blob);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: data.subarray(0, 12), additionalData: enc.encode(`osted recovery v1|${uid}`) },
      key,
      data.subarray(12),
    );
    return b64(pt);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- handing the identity to a new device

async function transferKey(myEcdh: CryptoKey, theirPub: string, uid: string, newSid: string) {
  const pub = await crypto.subtle.importKey("raw", unb64(theirPub), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, myEcdh, 256);
  const hk = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(`osted identity wrap v1|${uid}|${newSid}`) },
    hk,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function wrapIdentity(identityPkcs8: string, myEcdh: CryptoKey, theirPub: string, uid: string, newSid: string) {
  const key = await transferKey(myEcdh, theirPub, uid, newSid);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = enc.encode(`osted identity wrap v1|${uid}|${newSid}`);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, unb64(identityPkcs8)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return b64(out);
}

export async function unwrapIdentity(wrapped: string, myEcdh: CryptoKey, approverPub: string, uid: string, mySid: string) {
  try {
    const key = await transferKey(myEcdh, approverPub, uid, mySid);
    const data = unb64(wrapped);
    const aad = enc.encode(`osted identity wrap v1|${uid}|${mySid}`);
    return b64(await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.subarray(0, 12), additionalData: aad }, key, data.subarray(12)));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- pins (trust on first use)

/**
 * The identity this PC first saw for each person. Kept per logged-in account,
 * so two accounts on one PC do not share what they confirmed.
 */
export class Pins {
  private map: Record<string, string> = {};
  /** Identities the user compared with the person. Only counts while it equals the pin. */
  private checked: Record<string, string> = {};
  private key = "";
  /** The logged-in account. */
  me = "";
  /** People whose identity is now different from the pinned one, waiting for the user. */
  changed = new Map<string, string>(); // replaced, never edited, so React sees each change
  /** Goes up on every change, for useSyncExternalStore. */
  version = 0;
  private listeners = new Set<() => void>();

  load(myUid: string) {
    this.me = myUid;
    this.key = "osted.pins." + myUid;
    this.changed = new Map();
    this.map = read(this.key);
    this.checked = read(this.key + ".verified");
    this.emit();
  }

  private save() {
    try {
      localStorage.setItem(this.key, JSON.stringify(this.map));
      localStorage.setItem(this.key + ".verified", JSON.stringify(this.checked));
    } catch {
      /* without storage every start is a first use */
    }
  }

  /** "ok" the first time and when it matches; "changed" when it does not. */
  check(uid: string, identity: string): "ok" | "changed" {
    const pinned = this.map[uid];
    if (!pinned) {
      this.map[uid] = identity;
      this.save();
      this.emit();
      return "ok";
    }
    if (pinned === identity) return "ok";
    if (this.changed.get(uid) !== identity) {
      this.changed = new Map(this.changed).set(uid, identity);
      this.emit();
    }
    return "changed";
  }

  pinned(uid: string): string | undefined {
    return this.map[uid];
  }

  /** The user compared codes with this person, it is still the pinned identity, and nothing different showed up since. */
  verified(uid: string): boolean {
    return !!this.checked[uid] && this.checked[uid] === this.map[uid] && !this.changed.has(uid);
  }

  /** Was verified before, and now the server shows a different identity. */
  wasVerified(uid: string): boolean {
    return !!this.checked[uid] && this.changed.has(uid);
  }

  /** Marks the person as verified. Refused when `identity` is not the pinned one. */
  verify(uid: string, identity: string): boolean {
    if (this.map[uid] !== identity) return false;
    this.checked[uid] = identity;
    this.save();
    this.emit();
    return true;
  }

  unverify(uid: string) {
    delete this.checked[uid];
    this.save();
    this.emit();
  }

  /** The user looked into it and accepts the new identity. It starts out not verified. */
  accept(uid: string) {
    const next = this.changed.get(uid);
    if (!next) return;
    this.map[uid] = next;
    delete this.checked[uid];
    this.changed = new Map(this.changed);
    this.changed.delete(uid);
    this.save();
    this.emit();
  }

  /** Our own identity changed on purpose (reset on this device). */
  set(uid: string, identity: string) {
    this.map[uid] = identity;
    if (this.changed.has(uid)) {
      this.changed = new Map(this.changed);
      this.changed.delete(uid);
    }
    this.save();
    this.emit();
  }

  subscribe(fn: () => void) {
    this.listeners.add(fn);
    return () => void this.listeners.delete(fn);
  }

  private emit() {
    this.version++;
    for (const fn of this.listeners) fn();
  }
}

function read(key: string): Record<string, string> {
  try {
    const v = JSON.parse(localStorage.getItem(key) ?? "{}");
    return v && typeof v === "object" ? v : {};
  } catch {
    return {};
  }
}

export const pins = new Pins();
