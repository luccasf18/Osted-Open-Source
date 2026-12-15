// Warns before saving files that can run code on the PC (programs, scripts,
// shortcuts, installers, Office files with macros). The name alone can lie
// ("foto.jpg" that is really a program), so the decrypted bytes are checked
// too, in memory, before anything touches the disk.

/** Opening one of these can run code. */
const RUNS = new Set([
  // Windows programs and installers
  "exe", "scr", "com", "pif", "msi", "msix", "msixbundle", "msp", "mst", "appx", "appxbundle",
  "application", "appref-ms", "gadget", "cpl", "dll", "ocx", "sys", "drv", "efi",
  // Windows scripts and shortcuts
  "bat", "cmd", "ps1", "psm1", "psd1", "ps1xml", "psc1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "wsc",
  "hta", "lnk", "url", "scf", "inf", "reg", "chm", "msc", "library-ms", "settingcontent-ms", "search-ms",
  "website", "xbap", "ws",
  // disk images that Windows opens like a folder full of programs
  "iso", "img", "vhd", "vhdx",
  // Office files that can carry macros or add-ins
  "docm", "dotm", "xlsm", "xltm", "xlam", "xll", "pptm", "potm", "ppam", "ppsm", "sldm", "one",
  // other runtimes
  "jar", "jnlp", "py", "pyw", "pyc", "rb", "pl", "php", "lua",
  // Linux / macOS
  "sh", "bash", "zsh", "run", "bin", "appimage", "deb", "rpm", "desktop", "command", "app", "pkg", "dmg",
  // Android
  "apk", "xapk",
]);

/** Can hide one of the above inside; worth a short note, not a stop. */
const PACKS = new Set(["zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab", "zst"]);

export type FileRisk =
  | { level: "ok" }
  | { level: "pack"; ext: string }
  | { level: "runs"; ext: string; disguised?: string; reason: "name" | "content" };

function extOf(name: string): string {
  const n = name.trim().replace(/[.\s]+$/, "").toLowerCase();
  const i = n.lastIndexOf(".");
  return i > 0 ? n.slice(i + 1) : "";
}

/** "foto.jpg.exe": the extension it pretends to have. */
function fakeExt(name: string): string | undefined {
  const parts = name.trim().replace(/[.\s]+$/, "").toLowerCase().split(".");
  if (parts.length < 3) return undefined;
  const prev = parts[parts.length - 2].trim();
  return /^(jpe?g|png|gif|webp|bmp|pdf|docx?|xlsx?|pptx?|txt|mp[34]|mov|avi|mkv|wav|zip|rar)$/.test(prev) ? prev : undefined;
}

export function riskByName(name: string): FileRisk {
  const ext = extOf(name);
  if (RUNS.has(ext)) return { level: "runs", ext, disguised: fakeExt(name), reason: "name" };
  if (PACKS.has(ext)) return { level: "pack", ext };
  return { level: "ok" };
}

/** What the first bytes say the file really is, when that is a program. */
export function programInside(b: Uint8Array): string | null {
  const at = (i: number, ...v: number[]) => v.every((x, k) => b[i + k] === x);
  if (b.length < 4) return null;
  if (at(0, 0x4d, 0x5a)) return "programa do Windows";
  if (at(0, 0x7f, 0x45, 0x4c, 0x46)) return "programa do Linux";
  if (at(0, 0xcf, 0xfa, 0xed, 0xfe) || at(0, 0xce, 0xfa, 0xed, 0xfe) || at(0, 0xca, 0xfe, 0xba, 0xbe)) return "programa do macOS";
  if (at(0, 0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00)) return "atalho do Windows";
  if (at(0, 0x23, 0x21)) return "script";
  if (at(0, 0x64, 0x65, 0x78, 0x0a)) return "app de Android";
  return null;
}

/** Name and content together. Content wins: a program is a program whatever it is called. */
export function riskOf(name: string, head: Uint8Array | null): FileRisk {
  const byName = riskByName(name);
  const inside = head ? programInside(head) : null;
  if (inside && byName.level !== "runs") {
    const ext = extOf(name);
    return { level: "runs", ext: inside, disguised: ext || undefined, reason: "content" };
  }
  return byName;
}
