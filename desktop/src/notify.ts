// Notifications: a system notification, a short sound and a mention counter
// when a message is for you. All preferences live only on this PC (nothing is
// sent to the server), and the text shown is the decrypted one, so the
// notification is built here, never by the server.
import { ipc } from "./ipc";
import { playMention } from "./sounds";
import type { Message } from "./types";

/** Per channel: every message, only when I am mentioned, or nothing. */
export type Level = "all" | "mentions" | "none";

export type NotifyPrefs = {
  /** System notifications at all. */
  on: boolean;
  sound: boolean;
  /** Show what was written; off shows only who and where. */
  preview: boolean;
  levels: Record<string, Level>;
};

const KEY = "osted.notify";
const DEFAULTS: NotifyPrefs = { on: true, sound: true, preview: true, levels: {} };

let prefs: NotifyPrefs = load();
const listeners = new Set<() => void>();

function load(): NotifyPrefs {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    const levels: Record<string, Level> = {};
    for (const [k, v] of Object.entries(raw.levels ?? {})) if (v === "all" || v === "none" || v === "mentions") levels[k] = v;
    return {
      on: raw.on !== false,
      sound: raw.sound !== false,
      preview: raw.preview !== false,
      levels,
    };
  } catch {
    return { ...DEFAULTS, levels: {} };
  }
}

export function notifyPrefs(): NotifyPrefs {
  return prefs;
}

export function setNotifyPrefs(next: Partial<NotifyPrefs>) {
  prefs = { ...prefs, ...next };
  try {
    localStorage.setItem(KEY, JSON.stringify(prefs));
  } catch {
    /* preference just won't persist */
  }
  listeners.forEach((f) => f());
}

export function onNotifyPrefs(f: () => void): () => void {
  listeners.add(f);
  return () => listeners.delete(f);
}

export function channelLevel(channelId: string): Level {
  return prefs.levels[channelId] ?? "mentions";
}

export function setChannelLevel(channelId: string, level: Level) {
  const levels = { ...prefs.levels };
  if (level === "mentions") delete levels[channelId];
  else levels[channelId] = level;
  setNotifyPrefs({ levels });
}

export function mentionsMe(m: Message, meId: string): boolean {
  return m.mention_everyone || (m.mentions ?? []).includes(meId);
}

/** Whether this message should get my attention at all. */
export function wantsAlert(m: Message, meId: string): boolean {
  if (m.author_id === meId || m.locked) return false;
  const level = channelLevel(m.channel_id);
  if (level === "none") return false;
  return level === "all" || mentionsMe(m, meId);
}

const lastByChannel = new Map<string, number>();

/**
 * Notification and sound for a message that wantsAlert. `looking` = the window
 * has focus and this channel is open: then nothing pops up.
 * At most one per channel every 4 s, so a burst of messages is one alert.
 */
export function showAlert(m: Message, where: string, meId: string, looking: boolean) {
  if (looking) return;
  const now = Date.now();
  if (now - (lastByChannel.get(m.channel_id) ?? 0) < 4000) return;
  lastByChannel.set(m.channel_id, now);
  if (prefs.sound) playMention();
  if (!prefs.on) return;
  const mentioned = mentionsMe(m, meId);
  const title = `${m.author_name}${where ? ` · ${where}` : ""}`;
  const files = m.attachments?.length ?? 0;
  const text = m.content.replace(/\s+/g, " ").trim();
  const body = !prefs.preview
    ? mentioned
      ? "Marcou você numa mensagem"
      : "Nova mensagem"
    : text
      ? text.length > 140
        ? text.slice(0, 139) + "…"
        : text
      : files
        ? files === 1
          ? "Enviou um arquivo"
          : `Enviou ${files} arquivos`
        : "Nova mensagem";
  ipc.notify(title, body).catch((e) => console.warn("notify", e));
}
