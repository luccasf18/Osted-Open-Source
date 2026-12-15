/**
 * End-to-end encryption of messages and files (the server's side is in
 * server/internal/api/e2ee_handlers.go and identity_handlers.go).
 *
 * - Each login (session) has its own ECDH P-256 key (for message keys) and
 *   ECDSA P-256 key (to sign). The private halves stay in the OS vault.
 * - The account identity (identity.ts) signs each device. Only signed devices
 *   get message keys, and the app checks those signatures itself.
 * - Each text channel goes through "epochs". An epoch is a random AES key made
 *   by the app of whoever sends first, encrypted (wrapped) separately for every
 *   approved device that can read the channel at that moment. When that set
 *   changes, the next sender makes a new epoch. People who arrive later cannot
 *   read older messages, and people who left cannot read new ones.
 * - A message carries the sending device's cert and is signed by that device,
 *   so nobody (the server or another member) can write in someone else's name.
 *   Each file has its own key, which travels inside the message.
 * - Every message also signs a random id and the time it was sent (by the
 *   server's clock, so a wrong PC clock does not matter). The app hides a
 *   message whose id it already saw (remembered on this PC) or whose time is
 *   more than a few minutes from the server's, so the server cannot post an
 *   old message again as a new one.
 * - Messages are filled up to fixed sizes and files are rounded up before
 *   encrypting, so the server only learns roughly how big they are.
 */
import { b64, unb64 } from "./bytes";
import {
  approvalCode,
  certMessage,
  certValid,
  newRecoveryCode,
  newSigningPair,
  importSigner,
  openWithRecovery,
  pins,
  publicOf,
  sealWithRecovery,
  sign,
  unwrapIdentity,
  verify,
  wrapIdentity,
  type DeviceInfo,
} from "./identity";
import { api, ApiError, ipc, type Identity } from "./ipc";
import { postWithPassword } from "./password";
import type { Attachment, Message } from "./types";
import { fileUrl } from "./ui";

export { b64, unb64 };

type Device = DeviceInfo;
type EpochInfo = { epoch: number; creator_key: string; members_hash: string };
type MyKey = { epoch: number; creator_key: string; creator: Device; wrapped: string };
type ChannelState = { devices: Device[]; members_hash: string; latest: EpochInfo | null; keys: MyKey[] };

export type FileMeta = {
  id: string;
  k: string; // file key (base64)
  iv: string;
  name: string;
  mime: string;
  kind: Attachment["kind"];
  size: number;
  w?: number;
  h?: number;
};
/** a = author, t = text, f = files, d = sending device, n = random id, ts = when it was sent (ms). */
type Body = { a: string; t: string; f?: FileMeta[]; d: Device; n: string; ts: number };
type Payload = { v: 2; b: string; s: string };

/** A message that could not be opened, and why. "copy" = an old message posted again. */
export type Locked = "before" | "broken" | "copy";

/** Where this device stands. "pending" = waiting for one of the account's devices (or the recovery code). */
export type DeviceStatus =
  | { kind: "loading" }
  | { kind: "ready" }
  | { kind: "pending"; code: string }
  | { kind: "error"; message: string };

export type ApprovalRequest = { session_id: string; device_name: string; public_key: string; sign_key: string; code: string };

/** What the OS vault keeps for this PC. The identity stays across logins of the same account. */
type Vault = {
  sid: string;
  priv: string; // ECDH, pkcs8
  pub: string;
  spriv?: string; // ECDSA, pkcs8
  spub?: string;
  uid?: string;
  ident?: string; // the account identity, pkcs8
};

const enc = new TextEncoder();
const dec = new TextDecoder();

async function aesEncrypt(key: CryptoKey, data: Uint8Array<ArrayBuffer>, aad: string): Promise<Uint8Array<ArrayBuffer>> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, key, data));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return out;
}

async function aesDecrypt(key: CryptoKey, data: Uint8Array<ArrayBuffer>, aad: string): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.subarray(0, 12), additionalData: enc.encode(aad) }, key, data.subarray(12)),
  );
}

/** What the server sees of a message: one of these sizes, not the real one. */
const MESSAGE_SIZES = [1024, 2048, 4096, 8192, 16384, 32768];

/** Fills with spaces up to the next size. JSON.parse ignores them on the other side. */
function padMessage(data: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  const size = MESSAGE_SIZES.find((n) => n >= data.length) ?? data.length;
  const out = new Uint8Array(size).fill(0x20);
  out.set(data);
  return out;
}

/** Largest file the server takes, minus the 16 bytes AES-GCM adds. */
const MAX_FILE_PLAIN = 50 * 1024 * 1024 - 16;

/**
 * Size a file is rounded up to before encrypting (the "Padmé" rule): at most
 * about 12% bigger, and many different sizes end up looking the same.
 */
function paddedSize(n: number): number {
  if (n < 2) return n;
  const e = Math.floor(Math.log2(n));
  const step = 2 ** (e - Math.floor(Math.log2(e)) - 1);
  const out = Math.ceil(n / step) * step;
  return n > MAX_FILE_PLAIN ? n : Math.min(out, MAX_FILE_PLAIN);
}

/** How far the signed send time may be from the time the server gives the message. */
const MAX_CLOCK_GAP = 5 * 60 * 1000;

/** Message ids remembered per channel on this PC, newest kept. */
const SEEN_PER_CHANNEL = 2000;

const importAes = (raw: Uint8Array<ArrayBuffer>, usages: KeyUsage[]) =>
  crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, usages);

/** Only the fields that go into a cert, in a fixed order (what gets embedded in messages). */
const pickDevice = (d: Device): Device => ({
  session_id: d.session_id,
  user_id: d.user_id,
  public_key: d.public_key,
  sign_key: d.sign_key,
  cert: d.cert,
  cert_at: d.cert_at,
  identity: d.identity,
});

type EpochKey = { key: CryptoKey; trust: "ok" | "changed" };

class MessageCrypto {
  private identity: Identity | null = null;
  private priv: CryptoKey | null = null;
  private pub = "";
  private signer: CryptoKey | null = null;
  private signPub = "";
  private vault: Vault | null = null;
  private me_: Device | null = null;
  private ready: Promise<void> | null = null;
  private states = new Map<string, Promise<ChannelState>>();
  private epochKeys = new Map<string, Promise<EpochKey | null>>();
  private files = new Map<string, Promise<string>>();
  private heads = new Map<string, Uint8Array>();
  private certChecks = new Map<string, Promise<boolean>>();
  private identities = new Map<string, Promise<string | null>>();
  /** Random ids of the messages opened, per channel: id -> the message that had it. Kept in localStorage. */
  private seen = new Map<string, Map<string, string>>();
  private seenKey = "";
  private seenTimer: number | undefined;

  status: DeviceStatus = { kind: "loading" };
  /** Shown once, right after this device made the account identity. */
  recoveryCode: string | null = null;
  private listeners = new Set<() => void>();

  subscribe(fn: () => void) {
    this.listeners.add(fn);
    return () => void this.listeners.delete(fn);
  }

  private emit() {
    for (const fn of this.listeners) fn();
  }

  private setStatus(s: DeviceStatus) {
    this.status = s;
    this.emit();
  }

  /** After login or resume: load (or make) this session's keys and find out if the device is approved. */
  start(identity: Identity) {
    if (this.identity?.session_id === identity.session_id && this.ready) return this.ready;
    this.identity = identity;
    this.states.clear();
    this.epochKeys.clear();
    this.recoveryCode = null;
    pins.load(identity.user_id);
    this.loadSeen(identity.user_id);
    this.setStatus({ kind: "loading" });
    this.ready = this.init(identity).catch((e) => {
      console.error("message keys", e);
      this.setStatus({ kind: "error", message: (e as Error).message });
      throw e;
    });
    return this.ready;
  }

  /** After an error (server down, say): try the start again. */
  retry() {
    const id = this.identity;
    if (!id) return Promise.resolve();
    this.ready = null;
    return this.start(id);
  }

  private async saveVault() {
    await ipc.messageKeySet(JSON.stringify(this.vault));
  }

  private async init(id: Identity) {
    let saved: Vault | null = null;
    try {
      const raw = await ipc.messageKeyGet();
      if (raw) saved = JSON.parse(raw);
    } catch {
      saved = null;
    }
    let v: Vault;
    if (saved && saved.sid === id.session_id) {
      v = saved;
    } else {
      const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
      v = {
        sid: id.session_id,
        priv: b64(await crypto.subtle.exportKey("pkcs8", pair.privateKey)),
        pub: b64(await crypto.subtle.exportKey("raw", pair.publicKey)),
        // The identity stays on this PC across logins of the same account.
        ...(saved?.uid === id.user_id && saved.ident ? { uid: saved.uid, ident: saved.ident } : {}),
      };
    }
    if (!v.spriv || !v.spub) {
      const s = await newSigningPair();
      v.spriv = s.pkcs8;
      v.spub = s.pub;
    }
    v.uid = id.user_id;
    this.vault = v;
    await this.saveVault();
    // Kept as non-extractable keys from here on; the exported copies live in the OS vault.
    this.priv = await crypto.subtle.importKey("pkcs8", unb64(v.priv), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    this.pub = v.pub;
    this.signer = await importSigner(v.spriv);
    this.signPub = v.spub;

    await this.putDevice();
    const server = await this.serverIdentity();
    if (!server) {
      await this.createIdentity();
      return;
    }
    if (v.ident && (await publicOf(v.ident)) === server) {
      pins.set(id.user_id, server);
      if (!(await this.approvedHere())) await this.putDevice(v.ident);
      await this.becomeReady(server);
      return;
    }
    if (v.ident) {
      // The account got a new identity somewhere else: the old one here is useless.
      delete v.ident;
      await this.saveVault();
    }
    if (await this.approvedHere()) {
      // Approved while the app was closed, or the approval was not picked up yet.
      if (await this.pickUpApproval()) return;
    }
    this.setStatus({ kind: "pending", code: await approvalCode(this.pub, this.signPub) });
  }

  private async putDevice(identPkcs8?: string) {
    const id = this.identity!;
    const body: Record<string, unknown> = { public_key: this.pub, sign_key: this.signPub };
    if (identPkcs8) {
      const at = Math.floor(Date.now() / 1000);
      body.cert = await sign(await importSigner(identPkcs8), certMessage(id.user_id, id.session_id, this.pub, this.signPub, at));
      body.cert_at = at;
    }
    try {
      await api("PUT", "/v1/e2ee/device", body);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        throw new Error("A chave de criptografia deste aparelho se perdeu. Saia e entre de novo para continuar conversando.");
      }
      throw e;
    }
  }

  private async serverIdentity(): Promise<string | null> {
    try {
      return (await api<{ public_key: string }>("GET", "/v1/e2ee/identity")).public_key;
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return null;
      throw e;
    }
  }

  private async approvedHere(): Promise<boolean> {
    const list = await api<{ session_id: string; approved: boolean }[]>("GET", "/v1/e2ee/devices");
    return list.some((d) => d.session_id === this.identity!.session_id && d.approved);
  }

  private async becomeReady(identityPub: string) {
    const id = this.identity!;
    const list = await this.myDevices();
    const mine = list.find((d) => d.session_id === id.session_id);
    this.me_ = {
      session_id: id.session_id,
      user_id: id.user_id,
      public_key: this.pub,
      sign_key: this.signPub,
      cert: mine?.cert ?? "",
      cert_at: mine?.cert_at ?? 0,
      identity: identityPub,
    };
    this.states.clear();
    this.epochKeys.clear();
    this.setStatus({ kind: "ready" });
  }

  /** This account's devices, with their certs (ours goes inside every message we sign). */
  private myDevices(): Promise<{ session_id: string; cert: string | null; cert_at: number | null; approved: boolean }[]> {
    return api("GET", "/v1/e2ee/devices");
  }

  /** First device of the account: make the identity and the recovery code. */
  private async createIdentity() {
    const id = this.identity!;
    const ident = await newSigningPair();
    const code = newRecoveryCode();
    const sealed = await sealWithRecovery(ident.pkcs8, code, id.user_id);
    const at = Math.floor(Date.now() / 1000);
    const cert = await sign(await importSigner(ident.pkcs8), certMessage(id.user_id, id.session_id, this.pub, this.signPub, at));
    try {
      await api("PUT", "/v1/e2ee/identity", {
        public_key: ident.pub,
        recovery_blob: sealed.blob,
        recovery_salt: sealed.salt,
        cert,
        cert_at: at,
      });
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        // Another device of this account got there first.
        this.setStatus({ kind: "pending", code: await approvalCode(this.pub, this.signPub) });
        return;
      }
      throw e;
    }
    this.vault!.ident = ident.pkcs8;
    await this.saveVault();
    pins.set(id.user_id, ident.pub);
    this.recoveryCode = code;
    await this.becomeReady(ident.pub);
  }

  // ---------------------------------------------------------------- new device: getting approved

  /** Tells the account's other devices that this one wants in. */
  async askApproval() {
    await api("POST", "/v1/e2ee/device/approval-request");
  }

  /** Called when the server says another device approved us (or on start). Returns true when done. */
  async pickUpApproval(): Promise<boolean> {
    const id = this.identity!;
    let got: { wrapped: string; approver: Device };
    try {
      got = await api("GET", "/v1/e2ee/device/approval");
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return false;
      throw e;
    }
    const server = await this.serverIdentity();
    const a = got.approver;
    // The approver must be one of our own devices, signed by our identity.
    if (!server || a.user_id !== id.user_id || a.identity !== server || !(await certValid(a))) {
      throw new Error("A aprovação recebida não confere com a identidade da sua conta. Ela foi ignorada.");
    }
    const ident = await unwrapIdentity(got.wrapped, this.priv!, a.public_key, id.user_id, id.session_id);
    if (!ident || (await publicOf(ident)) !== server) {
      throw new Error("A aprovação recebida não confere com a identidade da sua conta. Ela foi ignorada.");
    }
    if (pins.pinned(id.user_id) && pins.pinned(id.user_id) !== server) {
      throw new Error("A identidade da sua conta é diferente da que este PC conhecia. Confira com outro aparelho seu antes de continuar.");
    }
    this.vault!.ident = ident;
    await this.saveVault();
    pins.set(id.user_id, server);
    await api("DELETE", "/v1/e2ee/device/approval").catch(() => {});
    await this.becomeReady(server);
    return true;
  }

  /** Uses the recovery code written down when the account was created. */
  async useRecoveryCode(code: string) {
    const id = this.identity!;
    const r = await api<{ recovery_blob: string; recovery_salt: string }>("GET", "/v1/e2ee/identity/recovery");
    const ident = await openWithRecovery(r.recovery_blob, r.recovery_salt, code, id.user_id);
    if (!ident) throw new Error("Código de recuperação errado. Confira letra por letra.");
    const server = await this.serverIdentity();
    if (!server || (await publicOf(ident)) !== server) {
      throw new Error("Esse código é de uma identidade antiga desta conta. Ela foi trocada depois.");
    }
    this.vault!.ident = ident;
    await this.saveVault();
    pins.set(id.user_id, server);
    await this.putDevice(ident);
    await this.becomeReady(server);
  }

  /**
   * Lost every device and the recovery code: a new identity. Friends get a
   * warning, old messages stay unreadable here, other devices are logged out.
   */
  async resetIdentity(password: string, totp: string): Promise<string> {
    const id = this.identity!;
    const ident = await newSigningPair();
    const code = newRecoveryCode();
    const sealed = await sealWithRecovery(ident.pkcs8, code, id.user_id);
    const at = Math.floor(Date.now() / 1000);
    const cert = await sign(await importSigner(ident.pkcs8), certMessage(id.user_id, id.session_id, this.pub, this.signPub, at));
    await postWithPassword("/v1/e2ee/identity/reset", password, {
      public_key: ident.pub,
      recovery_blob: sealed.blob,
      recovery_salt: sealed.salt,
      cert,
      cert_at: at,
      totp: totp.trim(),
    });
    this.vault!.ident = ident.pkcs8;
    await this.saveVault();
    pins.set(id.user_id, ident.pub);
    this.recoveryCode = code;
    await this.becomeReady(ident.pub);
    return code;
  }

  /** A new recovery code (the old one stops working). */
  async newRecoveryCode(): Promise<string> {
    const id = this.identity!;
    const ident = this.vault?.ident;
    if (!ident) throw new Error("Este aparelho ainda não foi aprovado.");
    const code = newRecoveryCode();
    const sealed = await sealWithRecovery(ident, code, id.user_id);
    const sig = await sign(await importSigner(ident), `osted recovery v1|${id.user_id}|${sealed.blob}|${sealed.salt}`);
    await api("PUT", "/v1/e2ee/identity/recovery", { recovery_blob: sealed.blob, recovery_salt: sealed.salt, sig });
    return code;
  }

  // ---------------------------------------------------------------- old device: approving a new one

  async describeRequest(r: { session_id: string; device_name?: string; public_key: string; sign_key: string }): Promise<ApprovalRequest> {
    return { session_id: r.session_id, device_name: r.device_name ?? "", public_key: r.public_key, sign_key: r.sign_key, code: await approvalCode(r.public_key, r.sign_key) };
  }

  /** Devices of this account still waiting, to list in the Security tab. */
  async waitingDevices(): Promise<ApprovalRequest[]> {
    const list = await api<{ session_id: string; device_name: string; public_key: string | null; sign_key: string | null; approved: boolean }[]>(
      "GET",
      "/v1/e2ee/devices",
    );
    return Promise.all(
      list
        .filter((d) => !d.approved && d.public_key && d.sign_key)
        .map((d) => this.describeRequest({ session_id: d.session_id, device_name: d.device_name, public_key: d.public_key!, sign_key: d.sign_key! })),
    );
  }

  /** Signs the new device and hands it the identity, encrypted so only it can open it. */
  async approve(r: ApprovalRequest) {
    const id = this.identity!;
    const ident = this.vault?.ident;
    if (this.status.kind !== "ready" || !ident) throw new Error("Este aparelho ainda não foi aprovado, então não pode aprovar outros.");
    const at = Math.floor(Date.now() / 1000);
    const cert = await sign(await importSigner(ident), certMessage(id.user_id, r.session_id, r.public_key, r.sign_key, at));
    const wrapped = await wrapIdentity(ident, this.priv!, r.public_key, id.user_id, r.session_id);
    await api("POST", `/v1/e2ee/devices/${r.session_id}/approve`, { cert, cert_at: at, wrapped });
    this.invalidateAll();
  }

  private async me(): Promise<{ id: Identity; priv: CryptoKey; dev: Device; signer: CryptoKey }> {
    if (!this.ready) throw new Error("Entre de novo para usar as mensagens criptografadas.");
    await this.ready;
    if (this.status.kind !== "ready" || !this.me_) {
      throw new Error("Este aparelho ainda não foi aprovado. Aprove por outro aparelho seu ou use o código de recuperação.");
    }
    return { id: this.identity!, priv: this.priv!, dev: this.me_, signer: this.signer! };
  }

  /** Device signing for calls (e2ee.ts): null until this device is approved. */
  async callSigner(): Promise<{ dev: Device; sign: (msg: string) => Promise<string> } | null> {
    try {
      const { dev, signer } = await this.me();
      return { dev, sign: (msg) => sign(signer, msg) };
    } catch {
      return null;
    }
  }

  /** A new epoch arrived, or the readers changed: ask the server again next time. */
  invalidate(channelId: string) {
    this.states.delete(channelId);
  }

  /** Someone joined or left a server: every channel's reader list may be different. */
  invalidateAll() {
    this.states.clear();
  }

  private state(channelId: string, fresh = false): Promise<ChannelState> {
    if (fresh) this.states.delete(channelId);
    let p = this.states.get(channelId);
    if (!p) {
      p = api<ChannelState>("GET", `/v1/channels/${channelId}/e2ee`);
      p.catch(() => this.states.delete(channelId));
      this.states.set(channelId, p);
    }
    return p;
  }

  // ---------------------------------------------------------------- trust checks

  private certOk(d: Device): Promise<boolean> {
    const k = `${d.session_id}|${d.cert}|${d.identity}`;
    let p = this.certChecks.get(k);
    if (!p) {
      p = certValid(d);
      this.certChecks.set(k, p);
    }
    return p;
  }

  /**
   * Is this device really one of that person's? Its cert must check out, and the
   * identity must be the one this PC remembers for them.
   */
  async trust(d: Device): Promise<"ok" | "changed" | "bad"> {
    if (!(await this.certOk(d))) return "bad";
    return pins.check(d.user_id, d.identity);
  }

  /** A person's identity key as the server tells it (for authors who have no device left in the channel). */
  identityOf(uid: string): Promise<string | null> {
    let p = this.identities.get(uid);
    if (!p) {
      p = api<{ public_key: string }>("GET", `/v1/users/${uid}/identity`).then(
        (r) => r.public_key,
        () => null,
      );
      this.identities.set(uid, p);
    }
    return p;
  }

  /** A person's identity changed and the user accepts it: trust their devices again. */
  acceptIdentity(uid: string) {
    pins.accept(uid);
    this.epochKeys.clear();
    this.states.clear();
  }

  /** The key that only one device of ours and one other device can compute. */
  private async wrapKey(priv: CryptoKey, theirPub: string, channelId: string, epoch: number, recipient: string) {
    const pub = await crypto.subtle.importKey("raw", unb64(theirPub), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256);
    const hk = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(`osted message key wrap v1|${channelId}|${epoch}|${recipient}`) },
      hk,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  }

  private epochKey(channelId: string, epoch: number): Promise<EpochKey | null> {
    const k = `${channelId}:${epoch}`;
    let p = this.epochKeys.get(k);
    if (!p) {
      p = this.loadEpochKey(channelId, epoch);
      this.epochKeys.set(k, p);
      // Not found may mean "not yet fetched": try the server again next time.
      p.then((key) => key || this.epochKeys.delete(k)).catch(() => this.epochKeys.delete(k));
    }
    return p;
  }

  private async loadEpochKey(channelId: string, epoch: number): Promise<EpochKey | null> {
    const { id, priv } = await this.me();
    let st = await this.state(channelId);
    if (!st.keys.some((k) => k.epoch === epoch) && (!st.latest || st.latest.epoch < epoch)) st = await this.state(channelId, true);
    const mine = st.keys.find((k) => k.epoch === epoch);
    if (!mine) return null; // made before this device could read the channel
    // Who made the epoch must be an approved device, and the key we got must be theirs.
    if (!mine.creator) throw new Error("epoch without a creator");
    const trust = await this.trust(mine.creator);
    if (trust === "bad" || mine.creator.public_key !== mine.creator_key) throw new Error("epoch from an unknown device");
    const wk = await this.wrapKey(priv, mine.creator_key, channelId, epoch, id.session_id);
    const raw = await aesDecrypt(wk, unb64(mine.wrapped), `osted epoch v1|${channelId}|${epoch}|${id.session_id}`);
    return { key: await importAes(raw, ["encrypt", "decrypt"]), trust };
  }

  /** The epoch to send with: the newest, unless the readers changed since (then a new one). */
  private async sendEpoch(channelId: string): Promise<{ epoch: number; key: CryptoKey }> {
    const { priv } = await this.me();
    for (let attempt = 0; attempt < 4; attempt++) {
      const st = await this.state(channelId, attempt > 0);
      const latest = st.latest;
      if (latest && latest.members_hash === st.members_hash) {
        const key = await this.epochKey(channelId, latest.epoch).catch(() => null);
        if (key && key.trust === "ok") return { epoch: latest.epoch, key: key.key };
      }
      // Keys go to approved devices only, and only after checking each cert here.
      const approved = st.devices.filter((d) => d.cert);
      const checks = await Promise.all(approved.map((d) => this.trust(d)));
      const changed = approved.filter((_, i) => checks[i] === "changed").map((d) => d.user_id);
      if (changed.length) throw new IdentityChanged([...new Set(changed)]);
      if (checks.includes("bad")) {
        throw new Error("Um aparelho deste canal tem uma assinatura que não confere. Por segurança a mensagem não foi enviada.");
      }
      const epoch = (latest?.epoch ?? 0) + 1;
      const raw = crypto.getRandomValues(new Uint8Array(32));
      const keys = await Promise.all(
        approved.map(async (d) => {
          const wk = await this.wrapKey(priv, d.public_key, channelId, epoch, d.session_id);
          return { session_id: d.session_id, wrapped: b64(await aesEncrypt(wk, raw, `osted epoch v1|${channelId}|${epoch}|${d.session_id}`)) };
        }),
      );
      try {
        await api("POST", `/v1/channels/${channelId}/e2ee/epochs`, { epoch, members_hash: st.members_hash, keys });
      } catch (e) {
        if (e instanceof ApiError && e.status === 409) continue; // someone else rotated, or the readers changed
        throw e;
      }
      const key = importAes(raw, ["encrypt", "decrypt"]);
      this.epochKeys.set(`${channelId}:${epoch}`, key.then((k) => ({ key: k, trust: "ok" as const })));
      this.states.delete(channelId);
      return { epoch, key: await key };
    }
    throw new Error("Não consegui preparar a criptografia deste canal. Tente de novo.");
  }

  /** Encrypts and signs a message for everyone who can read the channel now. */
  async encrypt(channelId: string, text: string, files: FileMeta[]): Promise<{ content: string; epoch: number }> {
    const { id, dev, signer } = await this.me();
    const { epoch, key } = await this.sendEpoch(channelId);
    const body: Body = {
      a: id.user_id,
      t: text,
      ...(files.length ? { f: files } : {}),
      d: pickDevice(dev),
      n: b64(crypto.getRandomValues(new Uint8Array(16))),
      ts: Date.now() + (await ipc.clockSkew().catch(() => 0)) * 1000,
    };
    const b = JSON.stringify(body);
    const payload: Payload = { v: 2, b, s: await sign(signer, `osted message v2|${channelId}|${epoch}|${b}`) };
    const ct = await aesEncrypt(key, padMessage(enc.encode(JSON.stringify(payload))), `osted message v1|${channelId}|${epoch}`);
    return { content: b64(ct), epoch };
  }

  /** Opens a message from the server. Text and files come back in the clear; or `locked` says why not. */
  async decrypt(m: Message): Promise<Message> {
    const locked = (why: Locked): Message => ({ ...m, content: "", attachments: [], locked: why });
    if (!m.epoch) return locked("broken");
    try {
      const ek = await this.epochKey(m.channel_id, m.epoch);
      if (!ek) return locked("before");
      const pt = await aesDecrypt(ek.key, unb64(m.content), `osted message v1|${m.channel_id}|${m.epoch}`);
      const p = JSON.parse(dec.decode(pt)) as Payload;
      if (p.v !== 2 || typeof p.b !== "string") return locked("broken");
      const body = JSON.parse(p.b) as Body;
      const d = body.d;
      // Signed by a device of the author, which the author's identity signed.
      if (!d || d.user_id !== body.a || !(await this.certOk(d))) return locked("broken");
      if (!(await verify(d.sign_key, `osted message v2|${m.channel_id}|${m.epoch}|${p.b}`, p.s))) return locked("broken");
      const pinned = pins.pinned(body.a) ?? (await this.identityOf(body.a));
      if (!pinned) pins.check(body.a, d.identity);
      let trust: Message["trust"] = !pinned || pinned === d.identity ? undefined : "changed";
      const [author, text, files] = [body.a, body.t as unknown, body.f];
      // The server says who wrote it; the encrypted, signed text must agree.
      if (author !== m.author_id || typeof text !== "string") return locked("broken");
      // Each message has its own random id and send time, both signed above.
      if (typeof body.n !== "string" || body.n.length < 16 || body.n.length > 64 || typeof body.ts !== "number") return locked("broken");
      if (Math.abs(Date.parse(m.created_at) - body.ts) > MAX_CLOCK_GAP) return locked("copy");
      if (!this.remember(m.channel_id, body.n, m.id)) return locked("copy");
      if (ek.trust === "changed" && !trust) trust = "changed";
      const server = new Map((m.attachments ?? []).map((a) => [a.id, a]));
      const attachments: Attachment[] = (files ?? [])
        .filter((f) => server.has(f.id))
        .map((f) => ({
          id: f.id,
          kind: f.kind,
          mime: f.mime,
          name: cleanText(String(f.name), false).slice(0, 120) || "arquivo",
          size: f.size,
          width: f.w,
          height: f.h,
          url: server.get(f.id)!.url,
          key: f.k,
          iv: f.iv,
        }));
      return { ...m, content: cleanText(text).slice(0, 4000), attachments, locked: undefined, trust };
    } catch (e) {
      console.warn("decrypt message", e);
      return locked("broken");
    }
  }

  private loadSeen(uid: string) {
    this.seenKey = "osted.seen." + uid;
    this.seen = new Map();
    try {
      const raw = JSON.parse(localStorage.getItem(this.seenKey) ?? "{}") as Record<string, [string, string][]>;
      for (const [ch, list] of Object.entries(raw)) if (Array.isArray(list)) this.seen.set(ch, new Map(list));
    } catch {
      /* nothing saved, or unreadable: start empty */
    }
  }

  /** False when another message already used this id in the channel. */
  private remember(channelId: string, n: string, messageId: string): boolean {
    let ch = this.seen.get(channelId);
    if (!ch) this.seen.set(channelId, (ch = new Map()));
    const first = ch.get(n);
    if (first) return first === messageId;
    ch.set(n, messageId);
    if (ch.size > SEEN_PER_CHANNEL) ch.delete(ch.keys().next().value!);
    window.clearTimeout(this.seenTimer);
    this.seenTimer = window.setTimeout(() => this.saveSeen(), 2000);
    return true;
  }

  private saveSeen() {
    const out: Record<string, [string, string][]> = {};
    for (const [ch, list] of this.seen) out[ch] = [...list];
    try {
      localStorage.setItem(this.seenKey, JSON.stringify(out));
    } catch {
      /* storage full: the ids still work until the app closes */
    }
  }

  /**
   * Same on every screen when nobody is in the middle: a hash of the identities
   * of everyone who can read the channel. Adding a device does not change it;
   * a new identity (or one swapped by the server) does.
   */
  async safetyCode(channelId: string): Promise<{ code: string; devices: number }> {
    const st = await this.state(channelId);
    const ids = [...new Set(st.devices.filter((d) => d.cert && d.identity).map((d) => `${d.user_id}:${d.identity}`))].sort();
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(ids.join("\n"))));
    const groups = [0, 2, 4].map((i) => String(((h[i] << 8) | h[i + 1]) % 10000).padStart(4, "0"));
    return { code: groups.join(" "), devices: st.devices.length };
  }

  // ---------------------------------------------------------------- files

  /** Encrypts a file before upload. Photos are redrawn first, which drops hidden data like GPS position. */
  async encryptFile(file: File): Promise<{ bytes: Uint8Array<ArrayBuffer>; meta: Omit<FileMeta, "id"> }> {
    let blob: Blob = file;
    let mime = safeMime(file.type);
    let kind = kindOf(mime);
    let w: number | undefined;
    let h: number | undefined;
    if (kind === "image") {
      try {
        const img = await createImageBitmap(file);
        w = img.width;
        h = img.height;
        if (mime !== "image/gif") {
          const canvas = new OffscreenCanvas(img.width, img.height);
          canvas.getContext("2d")!.drawImage(img, 0, 0);
          const out = mime === "image/png" ? "image/png" : mime === "image/webp" ? "image/webp" : "image/jpeg";
          blob = await canvas.convertToBlob({ type: out, quality: 0.92 });
          mime = out;
        }
        img.close();
      } catch {
        kind = "file"; // not a picture we can read: send it as a plain file
        mime = "application/octet-stream";
      }
    }
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const key = await importAes(raw, ["encrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new Uint8Array(await blob.arrayBuffer());
    // Zeros after the real bytes; the real size goes in the (encrypted) message.
    const padded = new Uint8Array(paddedSize(data.length));
    padded.set(data);
    const bytes = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, padded));
    return { bytes, meta: { k: b64(raw), iv: b64(iv), name: cleanName(file.name, mime), mime, kind, size: data.length, w, h } };
  }

  /** Downloads and decrypts a file; returns a local blob: link (cached for this run). */
  /** First bytes of a file opened here, to tell what it really is (filecheck.ts). */
  head(id: string): Uint8Array | null {
    return this.heads.get(id) ?? null;
  }

  openFile(a: Attachment): Promise<string> {
    let p = this.files.get(a.id);
    if (!p) {
      p = (async () => {
        if (!a.key || !a.iv) throw new Error("arquivo sem chave");
        const r = await fetch(fileUrl(a.url));
        if (!r.ok) throw new Error(r.status === 404 ? "Este arquivo não existe mais." : `Não consegui baixar o arquivo (${r.status}).`);
        const key = await importAes(unb64(a.key), ["decrypt"]);
        const full = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(a.iv) }, key, await r.arrayBuffer());
        if (a.size > full.byteLength) throw new Error("O arquivo chegou incompleto.");
        const pt = full.slice(0, a.size); // drop the padding
        this.heads.set(a.id, new Uint8Array(pt.slice(0, 16)));
        return URL.createObjectURL(new Blob([pt], { type: safeMime(a.mime) }));
      })();
      p.catch(() => this.files.delete(a.id));
      this.files.set(a.id, p);
    }
    return p;
  }
}

/** Only types the app shows inline keep their type; everything else is a plain download. */
const INLINE = new Set([
  "image/jpeg", "image/png", "image/webp", "image/gif", "image/avif",
  "video/mp4", "video/webm", "video/ogg",
  "audio/mpeg", "audio/ogg", "audio/wav", "audio/webm", "audio/mp4", "audio/aac", "audio/flac",
]);

function safeMime(t: string): string {
  const m = (t || "").toLowerCase().split(";")[0].trim();
  return INLINE.has(m) ? m : "application/octet-stream";
}

function kindOf(mime: string): Attachment["kind"] {
  if (mime.startsWith("image/")) return "image";
  if (mime.startsWith("video/")) return "video";
  if (mime.startsWith("audio/")) return "audio";
  return "file";
}

function cleanName(name: string, mime: string): string {
  // eslint-disable-next-line no-control-regex
  let n = cleanText(name || "arquivo", false).replace(/[\u0000-\u001f\u007f<>:"/\\|?*]/g, "_").slice(0, 120).trim() || "arquivo";
  if (mime === "image/jpeg" && !/\.jpe?g$/i.test(n)) n = n.replace(/\.[a-z0-9]+$/i, "") + ".jpg";
  if (mime === "image/png" && !/\.png$/i.test(n)) n = n.replace(/\.[a-z0-9]+$/i, "") + ".png";
  if (mime === "image/webp" && !/\.webp$/i.test(n)) n = n.replace(/\.[a-z0-9]+$/i, "") + ".webp";
  return n;
}

/**
 * The server cannot clean the text (it cannot read it), so the app does it:
 * drop control characters and the invisible
 * direction marks that can make text or a file name look like something else.
 */
export function cleanText(s: string, keepNewlines = true): string {
  let out = "";
  let zw = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if ((ch === "\n" || ch === "\t") && keepNewlines) {
      out += ch;
      zw = 0;
      continue;
    }
    if (c < 0x20 || (c >= 0x7f && c < 0xa0)) continue;
    if ((c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) || c === 0x200e || c === 0x200f || c === 0x061c) continue;
    if (c === 0xfeff || c === 0x2060 || c === 0x180e) continue;
    if (c === 0x200b || c === 0x200c || c === 0x200d) {
      if (++zw > 3) continue;
    } else zw = 0;
    out += ch;
  }
  return out;
}

/** Who the text mentions (<@id>) and whether it calls @everyone/@here: sent in the clear so the server can notify. */
export function mentionsOf(text: string): { mentions: string[]; everyone: boolean } {
  const ids = new Set<string>();
  for (const m of text.matchAll(/<@([0-9a-fA-F-]{36})>/g)) ids.add(m[1].toLowerCase());
  return { mentions: [...ids].slice(0, 20), everyone: /@everyone|@here/.test(text) };
}

/** Sending stopped because someone's identity is not the one this PC knew. */
export class IdentityChanged extends Error {
  constructor(public users: string[]) {
    super("A identidade de alguém deste canal mudou. Confira antes de mandar mensagens aqui.");
  }
}

export const messageCrypto = new MessageCrypto();
