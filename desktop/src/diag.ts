/**
 * "Copiar diagnóstico": a short report a friend can paste in a chat when
 * something goes wrong. Nothing is sent anywhere by the app: the person copies
 * it and decides who gets it.
 *
 * It holds the app version, the system, the network state, the audio devices
 * (names only) and the last warnings and errors of this run. Never message
 * text, passwords, tokens or keys: log lines are scrubbed before they are kept.
 */

const MAX_LINES = 150;
const lines: string[] = [];
let installed = false;

/** Strips things that must never leave the PC, even in a log line. */
export function scrub(s: string): string {
  return s
    .replace(/eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/g, "[token]") // JWTs
    .replace(/(DPoP|Bearer)\s+[\w.~+/=-]{12,}/gi, "$1 [token]")
    .replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, "[email]")
    .replace(/[A-Za-z0-9+/_-]{40,}={0,2}/g, "[dados]"); // keys, base64 blobs
}

function keep(level: string, args: unknown[]) {
  const text = args
    .map((a) => {
      if (a instanceof Error) return `${a.name}: ${a.message}`;
      if (typeof a === "string") return a;
      try {
        return JSON.stringify(a);
      } catch {
        return String(a);
      }
    })
    .join(" ");
  lines.push(`${new Date().toISOString().slice(11, 19)} ${level} ${scrub(text).slice(0, 400)}`);
  if (lines.length > MAX_LINES) lines.splice(0, lines.length - MAX_LINES);
}

/** Starts keeping this run's warnings and errors (in memory only). */
export function installDiagnostics() {
  if (installed) return;
  installed = true;
  for (const level of ["warn", "error"] as const) {
    const original = console[level].bind(console);
    console[level] = (...args: unknown[]) => {
      keep(level, args);
      original(...args);
    };
  }
  window.addEventListener("error", (e) => keep("crash", [e.message, `${e.filename}:${e.lineno}`]));
  window.addEventListener("unhandledrejection", (e) => keep("crash", [e.reason]));
}

export type DiagExtra = {
  version: string;
  call?: { inCall: boolean; transport?: string; rttMs?: number; encrypted?: boolean };
  online?: boolean;
};

export async function buildReport(extra: DiagExtra): Promise<string> {
  const out: string[] = [];
  out.push("Diagnóstico do Osted");
  out.push(`Versão: ${extra.version}`);
  out.push(`Sistema: ${navigator.userAgent}`);
  out.push(`Hora: ${new Date().toString()}`);
  out.push(`Internet: ${navigator.onLine ? "conectado" : "sem conexão"} · chat: ${extra.online ? "conectado" : "desconectado"}`);
  if (extra.call?.inCall) {
    out.push(
      `Call: sim · ${extra.call.transport ?? "?"} · ${extra.call.rttMs ?? "?"} ms · criptografia: ${extra.call.encrypted ? "sim" : "não"}`,
    );
  } else {
    out.push("Call: não");
  }
  try {
    const devs = await navigator.mediaDevices.enumerateDevices();
    const names = (kind: MediaDeviceKind) =>
      devs
        .filter((d) => d.kind === kind)
        .map((d) => (d.deviceId === "default" ? "(padrão) " : "") + (d.label || "sem nome"))
        .join(" | ") || "nenhum";
    out.push(`Microfones: ${names("audioinput")}`);
    out.push(`Saídas de som: ${names("audiooutput")}`);
    out.push(`Câmeras: ${names("videoinput")}`);
  } catch {
    out.push("Dispositivos: não consegui listar");
  }
  out.push("");
  out.push(lines.length ? `Últimos avisos e erros (${lines.length}):` : "Nenhum aviso ou erro nesta execução.");
  out.push(...lines);
  return out.join("\n");
}
