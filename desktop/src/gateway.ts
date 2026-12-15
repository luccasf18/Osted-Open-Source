// Real-time connection. Authenticates with a single-use ticket obtained through
// Rust; never sees an access token. Reconnects with jittered backoff and
// re-authenticates before the server's deadline.
import { ipc } from "./ipc";

export type GatewayEvent = { op: string; d: any };
type Listener = (e: GatewayEvent) => void;

const CLOSE_REVOKED = 4001;

export class Gateway {
  private ws: WebSocket | null = null;
  private listeners = new Set<Listener>();
  private stopped = false;
  private attempt = 0;
  private reauthTimer: number | undefined;
  private reconnectTimer: number | undefined;

  constructor(private url: string, private onRevoked: () => void) {}

  on(fn: Listener) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  start() {
    this.stopped = false;
    void this.connect();
  }

  stop() {
    this.stopped = true;
    window.clearTimeout(this.reauthTimer);
    window.clearTimeout(this.reconnectTimer);
    this.ws?.close(1000);
    this.ws = null;
  }

  private emit(e: GatewayEvent) {
    for (const l of this.listeners) l(e);
  }

  /**
   * The internet came back or the PC woke from sleep: a socket that looks open may
   * be dead (the server dropped it while we slept). Reconnect right away instead
   * of waiting for the backoff or for TCP to notice.
   */
  reconnectNow() {
    if (this.stopped) return;
    window.clearTimeout(this.reconnectTimer);
    this.attempt = 0;
    const old = this.ws;
    if (old) {
      this.ws = null;
      old.onclose = null;
      old.close(4000);
      this.emit({ op: "DISCONNECTED", d: { code: 4000 } });
    }
    void this.connect();
  }

  private async connect() {
    if (this.stopped) return;
    let ticket: string;
    try {
      ticket = await ipc.gatewayTicket();
    } catch {
      return this.scheduleReconnect();
    }
    const ws = new WebSocket(this.url);
    this.ws = ws;
    ws.onopen = () => ws.send(JSON.stringify({ op: "identify", d: { ticket } }));
    ws.onmessage = (ev) => {
      if (typeof ev.data !== "string" || ev.data.length > 1_000_000) return;
      let msg: GatewayEvent;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.op === "READY") {
        this.attempt = 0;
        this.scheduleReauth(msg.d?.reauth_in ?? 900);
      } else if (msg.op === "REAUTH_OK") {
        this.scheduleReauth(msg.d?.reauth_in ?? 900);
      }
      this.emit(msg);
    };
    ws.onclose = (ev) => {
      window.clearTimeout(this.reauthTimer);
      if (this.ws !== ws) return;
      this.ws = null;
      this.emit({ op: "DISCONNECTED", d: { code: ev.code } });
      if (ev.code === CLOSE_REVOKED) {
        this.stopped = true;
        this.onRevoked();
        return;
      }
      this.scheduleReconnect();
    };
  }

  private scheduleReauth(seconds: number) {
    window.clearTimeout(this.reauthTimer);
    const ms = Math.max(10, seconds - 60) * 1000;
    this.reauthTimer = window.setTimeout(async () => {
      try {
        const ticket = await ipc.gatewayTicket();
        this.ws?.send(JSON.stringify({ op: "reauth", d: { ticket } }));
      } catch {
        this.ws?.close();
      }
    }, ms);
  }

  private scheduleReconnect() {
    if (this.stopped) return;
    const base = Math.min(30_000, 1000 * 2 ** this.attempt++);
    const delay = base / 2 + Math.random() * (base / 2);
    this.reconnectTimer = window.setTimeout(() => void this.connect(), delay);
  }
}
