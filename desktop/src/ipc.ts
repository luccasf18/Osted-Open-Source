// Bridge to the native side: Rust (Tauri, Windows) or the Electron main process
// (Linux app, linux/). Tokens never cross this boundary: the UI asks the native
// side to make API calls, and it attaches the access token and a DPoP proof.
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type { Attachment } from "./types";

export type Identity = { user_id: string; session_id: string };
export type ApiResponse<T> = { status: number; body: T };

export class LoggedOut extends Error {}
/** Right password; the account also asks for a code from the authenticator app. */
export class TotpRequired extends Error {}

function wrap(e: unknown): Error {
  const msg = typeof e === "string" ? e : (e as Error)?.message ?? "erro";
  if (msg === "not logged in") return new LoggedOut(msg);
  if (msg === "totp required") return new TotpRequired("Digite o código do seu app autenticador.");
  return new Error(msg);
}

type NativeBridge = { invoke: (cmd: string, args: unknown, headers: Record<string, string> | null) => Promise<unknown> };
const NATIVE: NativeBridge | undefined =
  typeof window !== "undefined" ? (window as unknown as { ostedNative?: NativeBridge }).ostedNative : undefined;
const IN_APP = typeof window !== "undefined" && ("__TAURI_INTERNALS__" in window || NATIVE !== undefined);

async function call<T>(cmd: string, args?: Record<string, unknown> | Uint8Array, headers?: Record<string, string>): Promise<T> {
  if (!IN_APP) {
    throw new Error("Abra o Osted pelo app desktop (npm run tauri dev). No navegador ele não funciona: login e tokens ficam só no app.");
  }
  try {
    if (NATIVE) return (await NATIVE.invoke(cmd, args ?? null, headers ?? null)) as T;
    return await invoke<T>(cmd, args, headers ? { headers } : undefined);
  } catch (e) {
    throw wrap(e);
  }
}

export const ipc = {
  config: () => call<{ gateway_url: string; api_url: string; version?: string }>("config"),
  /** Use password.ts instead: these take the already hashed password. */
  register: (username: string, email: string, password: string) => call<void>("register", { username, email, password }),
  login: (email: string, password: string, totp?: string) => call<Identity>("login", { email, password, ...(totp ? { totp } : {}) }),
  resume: () => call<Identity>("resume"),
  logout: () => call<void>("logout"),
  messageKeyGet: () => call<string | null>("message_key_get"),
  messageKeySet: (value: string) => call<void>("message_key_set", { value }),
  /** Seconds to add to this PC's clock to get the server's. */
  clockSkew: () => call<number>("clock_skew"),
  gatewayTicket: () => call<string>("gateway_ticket"),
  openExternal: (url: string) => call<void>("open_external", { url }),
  /** System notification (Windows toast / Linux desktop notification). */
  notify: (title: string, body: string) => call<void>("notify", { title, body }),
  uploadAvatar: (data: string) => call<ApiResponse<unknown>>("upload_avatar", { data }),
  /** A newer signed version, or null (also null in builds without updates). */
  checkUpdate: () => call<{ version: string; notes?: string | null } | null>("check_update"),
  /** Downloads, checks the signature, installs and reopens the app. */
  installUpdate: () => call<void>("install_update"),
};

export class ApiError extends Error {
  constructor(public status: number, message: string, public code = "") {
    super(message);
  }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await call<ApiResponse<T>>("api", { method, path, body: body ?? null });
  if (r.status >= 400) {
    const b = r.body as { message?: string; error?: string } | null;
    throw new ApiError(r.status, b?.message ?? `erro ${r.status}`, b?.error ?? "");
  }
  return r.body;
}


/** Sends an already encrypted file (see msgcrypto.ts): the server stores opaque bytes. */
export async function uploadAttachment(channelId: string, bytes: Uint8Array): Promise<Attachment> {
  const r = await call<ApiResponse<Attachment>>("upload_attachment", bytes, { "x-channel": channelId, "x-name": "e2ee" });
  if (r.status >= 400) {
    const b = r.body as { message?: string } | null;
    throw new ApiError(r.status, b?.message ?? `erro ${r.status}`);
  }
  return r.body;
}

/** The app draws its own title bar; these move, shrink and close the real window. */
const IS_TAURI = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
export const appWindow = {
  /** False in a plain browser (dev page): no title bar there. */
  available: IS_APP_WINDOW(),
  minimize: () => (IS_TAURI ? getCurrentWindow().minimize() : call<void>("window_minimize")),
  toggleMaximize: () => (IS_TAURI ? getCurrentWindow().toggleMaximize() : call<void>("window_toggle_maximize")),
  close: () => (IS_TAURI ? getCurrentWindow().close() : call<void>("window_close")),
  isMaximized: () => (IS_TAURI ? getCurrentWindow().isMaximized() : call<boolean>("window_is_maximized")),
};

function IS_APP_WINDOW(): boolean {
  return IN_APP;
}
