// Checks an update file against the publisher's minisign signature (the format
// Tauri's signer writes: base64 of the .sig text). Same key signs the Windows
// and Linux builds; only its public half ships inside the app.
"use strict";
const crypto = require("node:crypto");
const { blake2b512 } = require("./blake2b.cjs");

// Node has BLAKE2b built in; Electron's crypto does not, so fall back to ours.
function hash(data) {
  try {
    return crypto.createHash("blake2b512").update(data).digest();
  } catch {
    return blake2b512(data);
  }
}

function lines(b64) {
  return Buffer.from(String(b64).trim(), "base64").toString("utf8").split("\n").map((l) => l.trim());
}

/** Public key: base64 of a minisign .pub file. Returns { keyId, key }. */
function parsePublicKey(b64) {
  const raw = Buffer.from(lines(b64)[1] ?? "", "base64");
  if (raw.length !== 42 || raw.toString("latin1", 0, 2) !== "Ed") throw new Error("chave pública de atualização inválida");
  const key = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: raw.subarray(10).toString("base64url") }, format: "jwk" });
  return { keyId: raw.subarray(2, 10), key };
}

/** True only when sigB64 is a valid signature of data by the key in pubB64. */
function verify(data, sigB64, pubB64) {
  try {
    const { keyId, key } = parsePublicKey(pubB64);
    const l = lines(sigB64);
    const sig = Buffer.from(l[1] ?? "", "base64");
    if (sig.length !== 74 || !sig.subarray(2, 10).equals(keyId)) return false;
    const alg = sig.toString("latin1", 0, 2);
    const signature = sig.subarray(10);
    // "ED": the signature covers the BLAKE2b-512 hash of the file; "Ed": the file itself.
    const msg = alg === "ED" ? hash(data) : alg === "Ed" ? data : null;
    if (!msg || !crypto.verify(null, msg, key, signature)) return false;
    // The trusted comment (file name, time) is signed too, together with the signature.
    const trusted = (l[2] ?? "").replace(/^trusted comment: /, "");
    const global = Buffer.from(l[3] ?? "", "base64");
    return crypto.verify(null, Buffer.concat([signature, Buffer.from(trusted, "utf8")]), key, global);
  } catch {
    return false;
  }
}

module.exports = { verify, parsePublicKey };
