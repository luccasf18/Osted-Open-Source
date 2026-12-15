// The only door between the UI and the main process: a fixed command list,
// mirroring the Tauri app's commands. No Node, no tokens, no file access.
"use strict";
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("ostedNative", {
  invoke: async (cmd, args, headers) => {
    const r = await ipcRenderer.invoke("osted", String(cmd), args ?? null, headers ?? null);
    if (r && Object.prototype.hasOwnProperty.call(r, "error")) throw r.error;
    return r ? r.ok : null;
  },
});
