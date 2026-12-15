/**
 * End-to-end encryption for calls.
 *
 * Every person in a call encrypts their own audio, camera and screen with a
 * random key of their own (AES-GCM, done frame by frame inside WebRTC by the
 * LiveKit worker). The server relays those frames but never has a key, so it
 * hears and sees nothing.
 *
 * Handing keys around, over the call's data channel:
 *   1. On joining, each app makes a fresh ECDH key pair for this call and says
 *      "hello" to the room with its public key.
 *   2. Whoever hears a hello answers with its media key, encrypted for that
 *      person alone (ECDH -> HKDF -> AES-GCM), along with its own public key.
 *   3. A newcomer that receives a key answers with its own key the same way.
 *   4. When someone leaves, everyone left makes a new media key and switches to
 *      it, so the one who left cannot decrypt what comes next.
 *
 * The server relays these messages too. It cannot open them, and it cannot
 * swap the public keys either: every hello and key message carries the sending
 * device's cert (signed by the account identity, see identity.ts) and a
 * signature over the call key. A participant whose signature does not check
 * out, or whose LiveKit name does not match the cert, gets no key from us and
 * its keys are ignored. The safety code is a last, visual check on top: when
 * everyone reads the same code out loud, the user can mark the people in the
 * call as verified (see Pins in identity.ts).
 */
import {
  BaseKeyProvider,
  createKeyMaterialFromBuffer,
  isE2EESupported,
  RoomEvent,
  type RemoteParticipant,
  type Room,
} from "livekit-client";
import E2EEWorker from "livekit-client/e2ee-worker?worker";
import { b64, unb64 } from "./bytes";
import { pins, verify, type DeviceInfo } from "./identity";
import { messageCrypto } from "./msgcrypto";

const TOPIC = "osted-e2ee";
const KEYRING = 16;
/** Time for everyone to receive a new key before we start using it. */
const SWITCH_DELAY = 1500;

/** d = the sender's device (with cert), s = its signature over "osted call v2|<livekit name>|<pk>". */
type Signed = { pk: string; d: DeviceInfo; s: string };
type Hello = { t: "hello" } & Signed;
type KeyMsg = { t: "key"; idx: number; iv: string; k: string } & Signed;
type Peer = { pk: string; wrap: Promise<CryptoKey>; sent: number; uid: string; ident: string };
/** A person in the call and the identity their signature checked out against. */
export type CallPerson = { uid: string; identity: string };

const enc = new TextEncoder();

const str = (v: unknown, max: number) => typeof v === "string" && v.length < max;

function signedOk(m: Record<string, unknown>): boolean {
  const d = m.d as Record<string, unknown> | undefined;
  return (
    str(m.pk, 200) && str(m.s, 200) && !!d && typeof d === "object" &&
    ["session_id", "user_id", "public_key", "sign_key", "cert", "identity"].every((k) => str(d[k], 200)) &&
    Number.isInteger(d.cert_at)
  );
}

function parse(payload: Uint8Array): Hello | KeyMsg | null {
  if (payload.length > 4096) return null;
  try {
    const m = JSON.parse(new TextDecoder().decode(payload));
    if (!m || !signedOk(m)) return null;
    if (m.t === "hello") return m;
    if (
      m.t === "key" &&
      Number.isInteger(m.idx) && m.idx >= 0 && m.idx < KEYRING &&
      typeof m.iv === "string" && m.iv.length < 40 &&
      typeof m.k === "string" && m.k.length < 200
    )
      return m;
  } catch {
    /* not ours or garbled: ignore */
  }
  return null;
}

/** One key per participant; a frame that fails to decrypt is dropped until the right key arrives. */
class Keys extends BaseKeyProvider {
  constructor() {
    super({ sharedKey: false, ratchetWindowSize: 0, failureTolerance: -1, keyringSize: KEYRING });
  }

  async set(raw: Uint8Array<ArrayBuffer>, identity: string, idx: number) {
    this.onSetEncryptionKey(await createKeyMaterialFromBuffer(raw.slice().buffer), identity, idx);
  }
}

export class CallCrypto {
  private readonly keys = new Keys();
  private readonly worker = new E2EEWorker();
  private ecdh: CryptoKeyPair | null = null;
  private pk = "";
  private identity = "";
  private mine = new Uint8Array(32);
  private idx = 0;
  private peers = new Map<string, Peer>();
  private room: Room | null = null;
  private rotateTimer: number | undefined;
  private switchTimer: number | undefined;
  private lastAsk = new Map<string, number>();
  private signed: Signed | null = null;
  private checked = new Map<string, Promise<boolean>>();
  /** Shown in the call: the same on every screen when nobody is in the middle. */
  safetyCode = "";
  /** Who was in the call when safetyCode was made: what "the codes match" vouches for. */
  codePeople: CallPerson[] = [];
  /** People in the call whose keys could not be verified; they hear and see nothing from us. */
  unverified = new Set<string>();

  constructor(private readonly onChange: () => void) {}

  static supported(): boolean {
    return isE2EESupported();
  }

  /** For `new Room({ e2ee: ... })`. The deprecated `e2ee` field (not `encryption`) keeps the data channel in the clear, which the key exchange needs. */
  options() {
    return { keyProvider: this.keys, worker: this.worker };
  }

  /** Before connecting: our key pair and media key, so the first frame is already encrypted. */
  async prepare(identity: string) {
    const signer = await messageCrypto.callSigner();
    if (!signer) throw new Error("Este aparelho ainda não foi aprovado. Aprove por outro aparelho seu para entrar em calls.");
    this.identity = identity;
    this.ecdh = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    this.pk = b64(await crypto.subtle.exportKey("raw", this.ecdh.publicKey));
    this.signed = { pk: this.pk, d: signer.dev, s: await signer.sign(`osted call v2|${identity}|${this.pk}`) };
    crypto.getRandomValues(this.mine);
    await this.keys.set(this.mine, identity, this.idx);
    void this.updateCode();
  }

  /** After connecting: listen and say hello. */
  async start(room: Room) {
    this.room = room;
    room
      .on(RoomEvent.DataReceived, (payload: Uint8Array, p?: RemoteParticipant, _k?: unknown, topic?: string) => {
        if (topic === TOPIC && p) void this.onMessage(p.identity, payload);
      })
      .on(RoomEvent.ParticipantDisconnected, (p: RemoteParticipant) => {
        this.peers.delete(p.identity);
        if (this.unverified.delete(p.identity)) this.onChange();
        void this.updateCode();
        this.scheduleRotate();
      })
      .on(RoomEvent.EncryptionError, (_e: Error, p?: { identity: string }) => {
        if (p && p.identity !== this.identity) this.ask(p.identity);
      });
    await this.send({ t: "hello", ...this.signed! });
  }

  stop() {
    window.clearTimeout(this.rotateTimer);
    window.clearTimeout(this.switchTimer);
    this.room = null;
    this.peers.clear();
  }

  private async send(msg: Hello | KeyMsg, to?: string[]) {
    const room = this.room;
    if (!room) return;
    await room.localParticipant.publishData(enc.encode(JSON.stringify(msg)), {
      reliable: true,
      topic: TOPIC,
      destinationIdentities: to,
    });
  }

  /** The sender is the device it says, of the person LiveKit says, and signed this call key. */
  private verifySender(from: string, m: Signed): Promise<boolean> {
    const k = `${from}|${m.pk}|${m.s}`;
    let p = this.checked.get(k);
    if (!p) {
      p = (async () => {
        const [uid, sidPrefix] = from.split(".");
        const d = m.d;
        if (d.user_id !== uid || !sidPrefix || !d.session_id.startsWith(sidPrefix)) return false;
        if ((await messageCrypto.trust(d)) !== "ok") return false;
        return verify(d.sign_key, `osted call v2|${from}|${m.pk}`, m.s);
      })();
      this.checked.set(k, p);
    }
    return p;
  }

  private async onMessage(from: string, payload: Uint8Array) {
    const m = parse(payload);
    if (!m) return;
    if (!(await this.verifySender(from, m))) {
      if (!this.unverified.has(from)) {
        this.unverified.add(from);
        this.onChange();
      }
      console.warn("call key exchange: unverified participant", from);
      return;
    }
    if (this.unverified.delete(from)) this.onChange();
    try {
      const peer = await this.learn(from, m.pk, m.d);
      if (m.t === "key") {
        const raw = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: unb64(m.iv), additionalData: enc.encode(`${from}>${this.identity}|${m.idx}`) },
          await peer.wrap,
          unb64(m.k),
        );
        await this.keys.set(new Uint8Array(raw), from, m.idx);
      }
      // Either way, make sure they have our current key.
      await this.sendKey(from);
    } catch (e) {
      console.warn("call key exchange", e);
    }
  }

  /** Remembers someone's public key (a new one means they rejoined: start over with them). */
  private async learn(identity: string, pk: string, d: DeviceInfo): Promise<Peer> {
    const known = this.peers.get(identity);
    if (known && known.pk === pk) return known;
    const peer: Peer = { pk, wrap: this.wrapKey(pk), sent: -1, uid: d.user_id, ident: d.identity };
    this.peers.set(identity, peer);
    await peer.wrap; // a bad key throws here, before we use it
    void this.updateCode();
    return peer;
  }

  /** The key that only we and this person can compute. */
  private async wrapKey(theirPk: string): Promise<CryptoKey> {
    const pub = await crypto.subtle.importKey("raw", unb64(theirPk), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, this.ecdh!.privateKey, 256);
    const hk = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(32),
        info: enc.encode("osted call key wrap v1|" + [this.pk, theirPk].sort().join("|")),
      },
      hk,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  }

  private async sendKey(identity: string) {
    const peer = this.peers.get(identity);
    if (!peer || peer.sent === this.idx) return;
    const idx = this.idx;
    const key = this.mine.slice();
    peer.sent = idx;
    try {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const k = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: enc.encode(`${this.identity}>${identity}|${idx}`) },
        await peer.wrap,
        key,
      );
      await this.send({ t: "key", ...this.signed!, idx, iv: b64(iv), k: b64(k) }, [identity]);
    } catch (e) {
      if (peer.sent === idx) peer.sent = -1;
      throw e;
    }
  }

  /** We cannot decrypt someone: ask for their key again (and resend ours). At most every 3 s per person. */
  private ask(identity: string) {
    const now = Date.now();
    if (now - (this.lastAsk.get(identity) ?? 0) < 3000) return;
    this.lastAsk.set(identity, now);
    const peer = this.peers.get(identity);
    if (peer) peer.sent = -1;
    if (this.signed) void this.send({ t: "hello", ...this.signed }, [identity]).catch(() => {});
  }

  /** Someone left: new media key for everyone still here, then switch to it. */
  private scheduleRotate() {
    window.clearTimeout(this.rotateTimer);
    this.rotateTimer = window.setTimeout(() => {
      this.mine = crypto.getRandomValues(new Uint8Array(32));
      this.idx = (this.idx + 1) % KEYRING;
      for (const id of this.peers.keys()) void this.sendKey(id).catch(() => {});
      const idx = this.idx;
      const key = this.mine.slice();
      window.clearTimeout(this.switchTimer);
      this.switchTimer = window.setTimeout(() => {
        if (this.room && idx === this.idx) void this.keys.set(key, this.identity, idx);
      }, SWITCH_DELAY);
    }, 300);
  }

  private async updateCode() {
    const people = [...this.peers.values()].map((p) => ({ uid: p.uid, identity: p.ident }));
    const all = [[this.identity, this.pk], ...[...this.peers].map(([id, p]) => [id, p.pk])]
      .sort((a, b) => (a[0] < b[0] ? -1 : 1))
      .map((x) => x.join("="))
      .join(";");
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode("osted safety code v1|" + all)));
    const groups = [0, 2, 4].map((i) => String(((h[i] << 8) | h[i + 1]) % 10000).padStart(4, "0"));
    this.safetyCode = groups.join(" ");
    this.codePeople = people;
    this.onChange();
  }

  /**
   * Everyone said the code out loud and it is the same: the identities behind
   * the call keys are the real ones, so mark those people as verified.
   * `code` is the one the user saw; if it changed meanwhile, nothing happens.
   */
  confirmCode(code: string): number {
    if (!code || code !== this.safetyCode) return 0;
    let n = 0;
    for (const p of this.codePeople) if (pins.verify(p.uid, p.identity)) n++;
    return n;
  }
}
