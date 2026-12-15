// The password never leaves this PC. The app sends PBKDF2(password, e-mail)
// instead, and the server stores Argon2id of that. Someone who controls the
// server sees only a value that is slow to guess from and useless elsewhere.
import { api, ipc, type Identity } from "./ipc";

const ITERATIONS = 600_000; // OWASP 2023 advice for PBKDF2-SHA256

const enc = new TextEncoder();
const memo = new Map<string, string>();

function b64(bytes: ArrayBuffer): string {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}

const norm = (email: string) => email.trim().toLowerCase();

export async function prehash(password: string, email: string): Promise<string> {
  const id = norm(email) + "\n" + password;
  const hit = memo.get(id);
  if (hit) return hit;
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode("osted-login|" + norm(email)), iterations: ITERATIONS },
    key,
    256,
  );
  const out = b64(bits);
  memo.clear(); // keep at most one, and only while a sign-in is going on
  memo.set(id, out);
  return out;
}

export function forgetPrehash() {
  memo.clear();
}

export async function login(email: string, password: string, totp?: string): Promise<Identity> {
  return ipc.login(email, await prehash(password, email), totp);
}

export async function register(username: string, email: string, password: string): Promise<void> {
  const problem = passwordProblem(password, username, email);
  if (problem) throw new Error(problem);
  await ipc.register(username, email, await prehash(password, email));
}

let myEmail = "";
async function currentEmail(): Promise<string> {
  if (!myEmail) myEmail = (await api<{ email: string }>("GET", "/v1/users/@me")).email;
  return myEmail;
}

/** For actions that ask for the password again (2FA, identity reset...). Adds password and password_v to body. */
export async function postWithPassword<T>(path: string, password: string, body: Record<string, unknown>): Promise<T> {
  const pw = await prehash(password, await currentEmail());
  return api<T>("POST", path, { ...body, password: pw, password_v: 2 });
}

// Password rules (NIST 800-63B): length and a short blocklist. Checked here,
// because the server only ever sees the prehash.
const COMMON = new Set(
  `12345678 123456789 1234567890 password password1 password123 qwertyui qwerty123
  11111111 00000000 iloveyou abc12345 senha123 senha1234 12341234 87654321 sunshine princess
  football baseball welcome1 admin123 letmein1 trustno1 passw0rd 1q2w3e4r q1w2e3r4 asdfghjk
  zaq12wsx 1qaz2wsx dragon12 monkey12 minecraft flamengo corinthians palmeiras brasil123`.split(/\s+/),
);

export function passwordProblem(pw: string, username: string, email: string): string | null {
  const n = [...pw].length;
  if (n < 8) return "A senha precisa ter pelo menos 8 caracteres.";
  if (n > 128) return "A senha pode ter no máximo 128 caracteres.";
  const l = pw.toLowerCase();
  const local = norm(email).split("@")[0] ?? "";
  if (COMMON.has(l) || (username.length >= 4 && l.includes(username.toLowerCase())) || (local.length >= 4 && l.includes(local))) {
    return "Essa senha é fácil demais de adivinhar. Use uma frase que só você conheça.";
  }
  return null;
}
