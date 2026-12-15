// Osted for Linux: the same interface as the Windows app (desktop/src), in a
// bundled Chromium, because the system web engine on Linux (WebKitGTK) ships
// without WebRTC and cannot make calls.
//
// Security model, same as the Tauri app:
// - the UI is served from a private app:// origin, with a strict CSP;
// - it runs sandboxed, without Node, and can only ask the main process for a
//   fixed list of commands (preload.cjs);
// - tokens and the device key never reach the UI (client.cjs);
// - navigation, new windows, webviews and every permission except the
//   microphone, the camera, the screen picker and fullscreen are refused.
"use strict";

const path = require("node:path");
const fs = require("node:fs");
const {
  app,
  BrowserWindow,
  crashReporter,
  desktopCapturer,
  ipcMain,
  Notification,
  protocol,
  safeStorage,
  session,
  shell,
} = require("electron");
const { Client, LoggedOut, validateExternalUrl } = require("./client.cjs");
const { verify } = require("./updatesig.cjs");

const ORIGIN = "app://osted";
const UI_DIR = path.join(__dirname, "ui");
const PICKER_DIR = path.join(__dirname, "picker");
const CONFIG = loadConfig();

function loadConfig() {
  try {
    const c = JSON.parse(fs.readFileSync(path.join(__dirname, "config.json"), "utf8"));
    if (typeof c.api_url === "string" && typeof c.gateway_url === "string") return c;
  } catch {
    /* development: fall back to the local servers */
  }
  return {
    api_url: process.env.OSTED_API_URL || "http://localhost:8080",
    gateway_url: process.env.OSTED_GATEWAY_URL || "ws://localhost:8081/ws",
  };
}

// ---------------------------------------------------------------- crash log
// Everything stays on this computer: nothing is ever sent anywhere. If the app
// crashes, the friend can open this file (or the "Crashpad" folder next to it)
// and send it over.

const LOG_FILE = () => path.join(app.getPath("userData"), "osted.log");

function logLine(...parts) {
  const line = `${new Date().toISOString()} ${parts.map((p) => (p instanceof Error ? p.stack : typeof p === "string" ? p : JSON.stringify(p))).join(" ")}\n`;
  try {
    const f = LOG_FILE();
    // Keep the log small: start over past 1 MB.
    if (fs.existsSync(f) && fs.statSync(f).size > 1024 * 1024) fs.renameSync(f, f + ".old");
    fs.appendFileSync(f, line);
  } catch {
    /* no log, no crash */
  }
  process.stderr.write(line);
}

crashReporter.start({ uploadToServer: false, compress: true });
process.on("uncaughtException", (e) => logLine("main error:", e));
process.on("unhandledRejection", (e) => logLine("main promise:", e));

// ---------------------------------------------------------------- Chromium setup

protocol.registerSchemesAsPrivileged([
  { scheme: "app", privileges: { standard: true, secure: true, supportFetchAPI: true, stream: true, codeCache: true } },
]);
app.commandLine.appendSwitch("autoplay-policy", "no-user-gesture-required");
// Screen capture on Wayland goes through PipeWire and the desktop's own picker.
app.commandLine.appendSwitch("enable-features", "WebRTCPipeWireCapturer");
const WAYLAND = process.env.XDG_SESSION_TYPE === "wayland" || !!process.env.WAYLAND_DISPLAY;

if (!app.requestSingleInstanceLock()) {
  app.quit();
}

// ---------------------------------------------------------------- secret store

/** Secrets encrypted by the system keyring (GNOME Keyring / KWallet) through safeStorage. */
class SecretStore {
  constructor(file) {
    this.file = file;
    try {
      this.data = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch {
      this.data = {};
    }
  }
  get(key) {
    const v = this.data[key];
    return v ? safeStorage.decryptString(Buffer.from(v, "base64")) : null;
  }
  set(key, value) {
    this.data[key] = safeStorage.encryptString(value).toString("base64");
    this.save();
  }
  delete(key) {
    delete this.data[key];
    this.save();
  }
  save() {
    const tmp = this.file + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
}

function createClient() {
  const backend = typeof safeStorage.getSelectedStorageBackend === "function" ? safeStorage.getSelectedStorageBackend() : "unknown";
  // "basic_text" means no keyring: secrets would be stored with a fixed, public key.
  if (!safeStorage.isEncryptionAvailable() || backend === "basic_text") {
    throw new Error(
      "Não encontrei o cofre de senhas do sistema, onde o Osted guarda seu login com segurança. " +
        "Instale e ative o gnome-keyring (ou o KWallet, no KDE) e abra o Osted de novo.",
    );
  }
  return new Client(CONFIG.api_url, new SecretStore(path.join(app.getPath("userData"), "secrets.json")));
}

// ---------------------------------------------------------------- serving the UI

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".woff2": "font/woff2",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".json": "application/json",
};

function contentSecurityPolicy() {
  const api = new URL(CONFIG.api_url);
  const gw = new URL(CONFIG.gateway_url);
  const connect = new Set(["'self'", api.origin, `${gw.protocol}//${gw.host}`]);
  if (api.protocol === "https:") {
    connect.add(`wss://${api.host}`); // voice server (LiveKit) on the same domain
  } else {
    connect.add("ws://localhost:7880").add("http://localhost:7880");
  }
  return [
    "default-src 'self'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    `img-src 'self' data: blob: ${api.origin}`,
    `media-src 'self' blob: mediastream: ${api.origin}`,
    "font-src 'self'",
    `connect-src ${[...connect].join(" ")}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-src 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
}

function serveFile(root, rel) {
  const file = path.normalize(path.join(root, rel));
  if (!file.startsWith(root + path.sep)) return new Response("", { status: 404 });
  let data;
  try {
    data = fs.readFileSync(file);
  } catch {
    return new Response("", { status: 404 });
  }
  const type = MIME[path.extname(file).toLowerCase()] ?? "application/octet-stream";
  const headers = { "Content-Type": type, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-cache" };
  if (type.startsWith("text/html")) headers["Content-Security-Policy"] = contentSecurityPolicy();
  return new Response(data, { headers });
}

function registerAppProtocol() {
  protocol.handle("app", (req) => {
    const u = new URL(req.url);
    if (u.host !== "osted") return new Response("", { status: 404 });
    let rel = decodeURIComponent(u.pathname);
    if (rel.startsWith("/__picker/")) return serveFile(PICKER_DIR, rel.slice("/__picker".length));
    if (rel === "/") rel = "/index.html";
    return serveFile(UI_DIR, rel);
  });
}

// ---------------------------------------------------------------- window

let mainWindow = null;

function isAppUrl(url) {
  return typeof url === "string" && url.startsWith(ORIGIN + "/");
}

function lockDown(contents) {
  contents.setWindowOpenHandler(({ url }) => {
    if (validateExternalUrl(url)) shell.openExternal(url);
    return { action: "deny" };
  });
  contents.on("will-navigate", (e, url) => {
    if (!isAppUrl(url)) e.preventDefault();
  });
  contents.on("will-redirect", (e, url) => {
    if (!isAppUrl(url)) e.preventDefault();
  });
  contents.on("will-attach-webview", (e) => e.preventDefault());
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 780,
    minWidth: 900,
    minHeight: 600,
    title: "Osted",
    backgroundColor: "#15123a",
    icon: path.join(__dirname, "icon.png"),
    autoHideMenuBar: true,
    // The app draws its own title bar (desktop/src/titlebar.tsx).
    frame: false,
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      spellcheck: false,
      devTools: !app.isPackaged,
    },
  });
  mainWindow.removeMenu();
  lockDown(mainWindow.webContents);
  mainWindow.loadURL(ORIGIN + "/index.html");
  // If the page crashes (out of memory, GPU driver problem), log why and reopen
  // it instead of leaving a dead window. Login survives: it lives in the keyring.
  let crashes = [];
  mainWindow.webContents.on("render-process-gone", (_e, details) => {
    logLine("page crashed:", details);
    if (details.reason === "clean-exit" || !mainWindow) return;
    const now = Date.now();
    crashes = crashes.filter((t) => now - t < 60_000).concat(now);
    if (crashes.length <= 3) mainWindow.reload();
  });
  mainWindow.webContents.on("unresponsive", () => logLine("page stopped responding"));
  mainWindow.webContents.on("responsive", () => logLine("page responding again"));
  mainWindow.webContents.on("console-message", (e) => {
    if (e.level === "error") logLine("page:", String(e.message).slice(0, 500));
  });
  mainWindow.on("focus", () => mainWindow?.flashFrame(false));
  mainWindow.on("closed", () => {
    mainWindow = null;
    // Closing the main window quits the app, even if a screen picker or another
    // helper window is still around (otherwise the app kept running in the background).
    quitNow();
  });
}

// ---------------------------------------------------------------- permissions and screen picker

function setupPermissions() {
  const ses = session.defaultSession;
  ses.setPermissionRequestHandler((contents, permission, callback, details) => {
    if (!isAppUrl(details.requestingUrl)) return callback(false);
    if (permission === "media") {
      // Microphone and camera (each only when the person turns it on in a call).
      const types = details.mediaTypes ?? [];
      return callback(types.length > 0 && types.every((t) => t === "audio" || t === "video"));
    }
    // "fullscreen": double-click or the button on a shared screen or camera.
    callback(permission === "display-capture" || permission === "speaker-selection" || permission === "fullscreen");
  });
  ses.setPermissionCheckHandler((contents, permission, origin) => origin === ORIGIN && permission === "media");
  ses.setDisplayMediaRequestHandler(async (request, callback) => {
    if (!isAppUrl(request.frame?.url) || !mainWindow) return callback({});
    try {
      // On Wayland the system picker already offers screens and windows; asking
      // for both types there opens it twice and can crash some desktops.
      const types = WAYLAND ? ["screen"] : ["screen", "window"];
      const sources = await desktopCapturer.getSources({ types, thumbnailSize: { width: 320, height: 180 } });
      // On Wayland the desktop already showed its own picker and returns one source.
      const chosen = sources.length <= 1 ? sources[0] : await pickSource(sources);
      callback(chosen ? { video: chosen } : {});
    } catch (e) {
      logLine("screen picker:", e);
      callback({});
    }
  });
}

/** Small window listing screens and windows (X11 sessions have no system picker). */
function pickSource(sources) {
  return new Promise((resolve) => {
    const picker = new BrowserWindow({
      parent: mainWindow,
      modal: true,
      width: 760,
      height: 560,
      title: "Compartilhar tela",
      backgroundColor: "#15123a",
      autoHideMenuBar: true,
      webPreferences: {
        preload: path.join(__dirname, "picker-preload.cjs"),
        contextIsolation: true,
        sandbox: true,
        nodeIntegration: false,
        devTools: false,
      },
    });
    picker.removeMenu();
    lockDown(picker.webContents);
    const id = picker.webContents.id;
    const list = sources.map((s) => ({ id: s.id, name: s.name, thumbnail: s.thumbnail.toDataURL() }));
    let done = false;
    const finish = (sourceId) => {
      if (done) return;
      done = true;
      ipcMain.removeHandler(`picker:list:${id}`);
      ipcMain.removeAllListeners(`picker:choose:${id}`);
      resolve(sources.find((s) => s.id === sourceId));
      if (!picker.isDestroyed()) picker.close();
    };
    ipcMain.handle(`picker:list:${id}`, (e) => (e.sender.id === id ? list : []));
    ipcMain.on(`picker:choose:${id}`, (e, sourceId) => {
      if (e.sender.id === id) finish(typeof sourceId === "string" ? sourceId : undefined);
    });
    picker.on("closed", () => finish(undefined));
    picker.loadURL(`${ORIGIN}/__picker/picker.html#${id}`);
  });
}

// ---------------------------------------------------------------- updates
// The build bakes in where to look (updates_url) and the public half of the key
// that signs every release (updater_pubkey). A download whose signature does not
// match is thrown away, so a compromised download site cannot push a fake app.

const MAX_UPDATE_BYTES = 400 * 1024 * 1024;
let pendingUpdate = null;

function newer(a, b) {
  const pa = String(a).split(/[.+-]/).map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split(/[.+-]/).map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) > (pb[i] ?? 0);
  return false;
}

/** How this copy was installed: an AppImage file, the .deb package, or neither (development). */
function installKind() {
  if (process.env.APPIMAGE && fs.existsSync(process.env.APPIMAGE)) return "appimage";
  if (app.isPackaged && app.getPath("exe").startsWith("/opt/Osted/")) return "deb";
  return null;
}

async function checkUpdate() {
  const kind = installKind();
  if (!CONFIG.updates_url || !CONFIG.updater_pubkey || !kind) return null;
  const res = await fetch(CONFIG.updates_url, { signal: AbortSignal.timeout(20_000), cache: "no-store" });
  if (!res.ok) throw new Error(`servidor de atualizações respondeu ${res.status}`);
  const info = await res.json();
  const asset = info?.[kind];
  if (typeof info?.version !== "string" || !newer(info.version, app.getVersion())) return null;
  if (typeof asset?.url !== "string" || !asset.url.startsWith("https://") || typeof asset.signature !== "string") return null;
  pendingUpdate = { version: info.version, kind, url: asset.url, signature: asset.signature };
  return { version: info.version, notes: typeof info.notes === "string" ? info.notes.slice(0, 2000) : null };
}

async function download(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(15 * 60_000) });
  if (!res.ok || !res.body) throw new Error(`download falhou (${res.status})`);
  const chunks = [];
  let size = 0;
  for await (const chunk of res.body) {
    size += chunk.length;
    if (size > MAX_UPDATE_BYTES) throw new Error("arquivo de atualização grande demais");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function run(cmd, args) {
  return new Promise((resolve) => {
    const p = require("node:child_process").spawn(cmd, args, { stdio: ["ignore", "ignore", "pipe"] });
    let err = "";
    p.stderr.on("data", (d) => (err = (err + d).slice(-2000)));
    p.on("error", (e) => resolve({ code: -1, err: e.message }));
    p.on("close", (code) => resolve({ code, err }));
  });
}

async function installUpdate() {
  const u = pendingUpdate;
  if (!u) throw new Error("Nenhuma atualização encontrada. Feche e abra o Osted de novo.");
  logLine(`update ${app.getVersion()} -> ${u.version} (${u.kind})`);
  const data = await download(u.url);
  if (!verify(data, u.signature, CONFIG.updater_pubkey)) {
    logLine("update signature rejected");
    throw new Error("A atualização baixada não tem a assinatura do Osted e foi descartada.");
  }
  if (u.kind === "appimage") {
    // Swap the file in place (same folder, so the rename is atomic) and reopen.
    const target = process.env.APPIMAGE;
    const tmp = `${target}.update`;
    fs.writeFileSync(tmp, data, { mode: 0o755 });
    fs.renameSync(tmp, target);
    app.relaunch({ execPath: target, args: [] });
  } else {
    // The .deb goes through the system installer; the desktop asks for the password.
    const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "osted-update-"));
    fs.chmodSync(dir, 0o755);
    const file = path.join(dir, `osted-${u.version}.deb`);
    fs.writeFileSync(file, data, { mode: 0o644 });
    const r = await run("pkexec", ["/usr/bin/apt-get", "install", "-y", file]);
    fs.rmSync(dir, { recursive: true, force: true });
    if (r.code === 126 || r.code === 127) throw new Error("A instalação foi cancelada.");
    if (r.code !== 0) {
      logLine("apt-get failed:", r.err);
      throw new Error("Não consegui instalar a atualização. Baixe a versão nova pelo link de sempre.");
    }
    app.relaunch();
  }
  pendingUpdate = null;
  setTimeout(() => app.exit(0), 300);
}

// ---------------------------------------------------------------- commands for the UI

let client = null;
let clientError = null;

function needClient() {
  if (!client) throw new Error(clientError ?? "Osted ainda está iniciando");
  return client;
}

const isUuid = (s) => typeof s === "string" && /^[0-9a-f-]{36}$/.test(s);
const str = (v, max = 4096) => (typeof v === "string" && v.length <= max ? v : "");

const commands = {
  config: () => ({ api_url: CONFIG.api_url, gateway_url: CONFIG.gateway_url, version: app.getVersion() }),
  check_update: () => checkUpdate(),
  install_update: () => installUpdate(),
  register: (a) => needClient().register(str(a?.username, 64), str(a?.email, 320), str(a?.password, 1024)),
  login: (a) => needClient().login(str(a?.email, 320), str(a?.password, 1024), "Osted Linux", str(a?.totp, 32) || undefined),
  resume: () => needClient().resume(),
  logout: () => needClient().logout(),
  api: (a) => needClient().request(str(a?.method, 10), str(a?.path, 512), a?.body ?? null),
  gateway_ticket: async () => {
    const r = await needClient().request("POST", "/v1/gateway/ticket", null);
    if (typeof r.body?.ticket !== "string") throw new Error("ticket indisponível");
    return r.body.ticket;
  },
  message_key_get: () => needClient().messageKey(),
  clock_skew: () => needClient().clockSkew,
  message_key_set: (a) => needClient().setMessageKey(str(a?.value, 4096)),
  notify: (a) => {
    const clean = (v, max) => str(v, 4096).replace(/[\u0000-\u0009\u000b-\u001f\u007f]/g, "").slice(0, max);
    if (!Notification.isSupported()) return;
    const n = new Notification({ title: clean(a?.title, 80), body: clean(a?.body, 200), silent: true, icon: path.join(__dirname, "icon.png") });
    n.on("click", () => {
      if (!mainWindow) return;
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    });
    n.show();
    if (mainWindow && !mainWindow.isFocused()) mainWindow.flashFrame(true);
  },
  window_minimize: () => mainWindow?.minimize(),
  window_toggle_maximize: () => (mainWindow?.isMaximized() ? mainWindow.unmaximize() : mainWindow?.maximize()),
  window_close: () => (mainWindow ? mainWindow.close() : quitNow()),
  window_is_maximized: () => !!mainWindow?.isMaximized(),
  open_external: (a) => {
    const url = str(a?.url, 2048);
    if (!validateExternalUrl(url)) throw new Error("link bloqueado");
    return shell.openExternal(url);
  },
  upload_avatar: (a) => {
    const data = str(a?.data, 7 * 1024 * 1024);
    if (!data) throw new Error("a imagem pode ter no máximo 5 MB");
    return needClient().upload("PUT", "/v1/users/@me/avatar", Buffer.from(data, "base64"), 5 * 1024 * 1024);
  },
  upload_attachment: (bytes, headers) => {
    const channel = headers?.["x-channel"];
    const name = headers?.["x-name"];
    if (!(bytes instanceof Uint8Array) || !isUuid(channel) || typeof name !== "string" || name.length > 300 || !/^[A-Za-z0-9\-_.%]*$/.test(name)) {
      throw new Error("arquivo inválido");
    }
    return needClient().upload("POST", `/v1/channels/${channel}/attachments?name=${name}`, bytes, 50 * 1024 * 1024);
  },
};

ipcMain.handle("osted", async (event, cmd, args, headers) => {
  // Only the app's own page in the main window may use these commands.
  if (!mainWindow || event.sender !== mainWindow.webContents || !isAppUrl(event.senderFrame?.url)) {
    return { error: "origem não permitida" };
  }
  const fn = Object.prototype.hasOwnProperty.call(commands, cmd) ? commands[cmd] : null;
  if (!fn) return { error: "comando desconhecido" };
  try {
    return { ok: (await fn(args, headers)) ?? null };
  } catch (e) {
    if (e instanceof LoggedOut) return { error: "not logged in" };
    const msg = e?.name === "TimeoutError" ? "o servidor demorou para responder" : String(e?.message ?? e);
    return { error: msg === "fetch failed" ? "não consegui falar com o servidor" : msg };
  }
});

// ---------------------------------------------------------------- start

app.on("web-contents-created", (_e, contents) => lockDown(contents));
app.on("child-process-gone", (_e, details) => {
  if (details.reason !== "clean-exit") logLine("process gone:", details);
});
app.on("second-instance", () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
});
app.on("window-all-closed", () => quitNow());

/** Quits, and if something holds the app open (a stuck call or capture), forces it after 3 s. */
function quitNow() {
  for (const w of BrowserWindow.getAllWindows()) if (!w.isDestroyed()) w.destroy();
  app.quit();
  setTimeout(() => app.exit(0), 3000).unref();
}

app.whenReady().then(() => {
  logLine(`start ${app.getVersion()} electron ${process.versions.electron} ${process.platform} ${WAYLAND ? "wayland" : "x11"} ${process.env.XDG_CURRENT_DESKTOP ?? ""}`);
  registerAppProtocol();
  setupPermissions();
  try {
    client = createClient();
  } catch (e) {
    clientError = e.message;
  }
  createWindow();
});
