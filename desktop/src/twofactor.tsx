/**
 * Settings > Segurança: turn two-step sign-in on and off.
 *
 * On: scan a QR code with an authenticator app (Google Authenticator, Aegis,
 * 2FAS, 1Password...), type a code and the password, then keep the ten
 * recovery codes somewhere safe. They are shown only once.
 */
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { encode } from "uqr";
import { api, ApiError } from "./ipc";
import { postWithPassword } from "./password";

type Setup = { secret: string; uri: string };

function Qr({ text }: { text: string }) {
  const qr = useMemo(() => encode(text, { ecc: "M", border: 2 }), [text]);
  const n = qr.size;
  let d = "";
  qr.data.forEach((row, y) => row.forEach((on, x) => on && (d += `M${x} ${y}h1v1h-1z`)));
  return (
    <svg className="qr" viewBox={`0 0 ${n} ${n}`} role="img" aria-label="QR code para o app autenticador" shapeRendering="crispEdges">
      <rect width={n} height={n} fill="#fff" />
      <path d={d} fill="#000" />
    </svg>
  );
}

function message(e: unknown): string {
  return e instanceof ApiError || e instanceof Error ? e.message : String(e);
}

export function TwoFactor({ enabled, onChange }: { enabled: boolean; onChange: (on: boolean) => void }) {
  const [step, setStep] = useState<"idle" | "scan" | "codes" | "disable">("idle");
  const [setup, setSetup] = useState<Setup | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [codes, setCodes] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setError("");
    setCode("");
    setPassword("");
  }, [step]);

  async function start() {
    setBusy(true);
    try {
      setSetup(await api<Setup>("POST", "/v1/users/@me/2fa/setup"));
      setStep("scan");
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }

  async function confirm(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await postWithPassword<{ recovery_codes: string[] }>("/v1/users/@me/2fa/enable", password, { code: code.trim() });
      setCodes(r.recovery_codes);
      setSetup(null);
      setStep("codes");
      onChange(true);
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }

  async function disable(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await postWithPassword("/v1/users/@me/2fa/disable", password, { code: code.trim() });
      setStep("idle");
      onChange(false);
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }

  async function copyCodes() {
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      setCopied(true);
    } catch {
      setError("Não consegui copiar. Selecione os códigos e copie com Ctrl+C.");
    }
  }

  return (
    <section className="twofactor" aria-labelledby="tf-title">
      <h3 id="tf-title">
        Verificação em duas etapas <span className={"tag " + (enabled ? "on" : "")}>{enabled ? "ativada" : "desativada"}</span>
      </h3>

      {step === "idle" && !enabled && (
        <>
          <p className="lead">
            Além da senha, o Osted pede um código que muda a cada 30 segundos no app autenticador do seu celular. Mesmo
            que alguém descubra sua senha, não entra sem o seu celular.
          </p>
          <button className="btn primary" disabled={busy} onClick={start}>
            Ativar
          </button>
        </>
      )}

      {step === "scan" && setup && (
        <form className="tf-scan" onSubmit={confirm}>
          <ol className="tf-steps">
            <li>Abra um app autenticador no celular (Google Authenticator, Aegis, 2FAS ou o do seu gerenciador de senhas).</li>
            <li>Escaneie o código abaixo. Se não der, digite a chave: <code className="tf-secret">{setup.secret.replace(/(.{4})/g, "$1 ").trim()}</code></li>
            <li>Digite o código de 6 dígitos que aparecer e sua senha.</li>
          </ol>
          <Qr text={setup.uri} />
          <label>
            Código do app
            <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={7} placeholder="123 456" required autoFocus />
          </label>
          <label>
            Sua senha
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
          </label>
          {error && <p className="error">{error}</p>}
          <div className="tf-actions">
            <button className="btn primary" disabled={busy}>{busy ? "Ativando…" : "Ativar"}</button>
            <button type="button" className="btn quiet" onClick={() => setStep("idle")}>Cancelar</button>
          </div>
        </form>
      )}

      {step === "codes" && (
        <div className="tf-codes">
          <p className="lead">
            Pronto, está ativada. Guarde estes códigos de recuperação num lugar seguro (num gerenciador de senhas ou
            impressos). Cada um funciona uma vez, se você perder o celular. <strong>Eles não aparecem de novo.</strong>
          </p>
          <ul className="codes">
            {codes.map((c) => (
              <li key={c}><code>{c}</code></li>
            ))}
          </ul>
          {error && <p className="error">{error}</p>}
          <div className="tf-actions">
            <button className="btn" onClick={copyCodes}>{copied ? "Copiados" : "Copiar códigos"}</button>
            <button className="btn primary" onClick={() => { setCodes([]); setStep("idle"); }}>Já guardei</button>
          </div>
        </div>
      )}

      {step === "idle" && enabled && (
        <>
          <p className="lead">Para entrar num aparelho novo, o Osted pede sua senha e o código do app autenticador.</p>
          <button className="btn quiet danger" onClick={() => setStep("disable")}>Desativar</button>
        </>
      )}

      {step === "disable" && (
        <form className="tf-scan" onSubmit={disable}>
          <p className="lead">
            Para desativar, confirme com o código do app (ou um código de recuperação) e sua senha. Se você é dono do Osted, sem a
            verificação em duas etapas não dá para aprovar contas nem criar servidores.
          </p>
          <label>
            Código
            <input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" maxLength={11} required autoFocus />
          </label>
          <label>
            Sua senha
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
          </label>
          {error && <p className="error">{error}</p>}
          <div className="tf-actions">
            <button className="btn danger" disabled={busy}>{busy ? "Desativando…" : "Desativar"}</button>
            <button type="button" className="btn quiet" onClick={() => setStep("idle")}>Cancelar</button>
          </div>
        </form>
      )}
    </section>
  );
}
