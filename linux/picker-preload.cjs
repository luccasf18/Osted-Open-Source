"use strict";
const { contextBridge, ipcRenderer } = require("electron");

const id = Number(location.hash.slice(1));
contextBridge.exposeInMainWorld("picker", {
  list: () => ipcRenderer.invoke(`picker:list:${id}`),
  choose: (sourceId) => ipcRenderer.send(`picker:choose:${id}`, sourceId),
});
