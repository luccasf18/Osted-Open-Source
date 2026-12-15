// Screens around device approval and identities (see identity.ts and msgcrypto.ts):
// the waiting screen of a new device, the prompt on old devices, the recovery
// code, the "someone's identity changed" banner, the Security tab section and
// the verified mark of people whose code the user compared.
import { useEffect, useMemo, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { identityCode, pins } from "./identity";
import type { Identity } from "./ipc";
import { messageCrypto, type ApprovalRequest } from "./msgcrypto";
import { Emblem, LockIcon, Mascot, VerifiedIcon } from "./ui";

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Re-renders when pins or verifications change. */
export function usePins() {
  return useSyncExternalStore(
    (fn) => pins.subscribe(fn),
    () => pins.version,
  );
}

export function useDeviceStatus() {
  return useSyncExternalStore(
    (fn) => messageCrypto.subscribe(fn),
    () => messageCrypto.status,
  );
}

/** Shows the app only on approved devices. */
export function DeviceGate({ id, onLogout, children }: { id: Identity; onLogout: () => void; children: ReactNode }) {
  // This login's keys for end-to-end encryption (msgcrypto.ts).
  useMemo(() => void messageCrypto.start(id), [id]);
  const status = useDeviceStatus();
  if (status.kind === "pending") return <PendingDevice code={status.code} onLogout={onLogout} />;
  if (status.kind === "loading")
    return (
      <div className="splash">
        <Mascot size={132} className="bob" />
      </div>
    );
  if (status.kind === "error")
    return (
      <div className="auth">
        <section className="auth-hero">
          <Emblem className="hero-emblem" />
        </section>
        <div className="auth-form">
          <h2>Não consegui preparar a criptografia</h2>
          <p className="error">{status.message}</p>
          <button className="btn primary" onClick={() => void messageCrypto.retry().catch(() => {})}>
            Tentar de novo
          </button>
          <button className="btn quiet" onClick={onLogout}>
            Sair
          </button>
        </div>
      </div>
    );
  return (
    <>
      {children}
      <RecoveryCodeOnce />
    </>
  );
}

// ---------------------------------------------------------------- new device

function PendingDevice({ code, onLogout }: { code: string; onLogout: () => void }) {
  const [way, setWay] = useState<"ask" | "code" | "reset">("ask");
  const [error, setError] = useState("");
  const [asked, setAsked] = useState(false);

  // Ask the other devices once, then check every few seconds whether one said yes.
  useEffect(() => {
    let stop = false;
    messageCrypto
      .askApproval()
      .then(() => !stop && setAsked(true))
      .catch((e) => !stop && setError(errText(e)));
    const t = window.setInterval(() => {
      messageCrypto.pickUpApproval().catch((e) => !stop && setError(errText(e)));
    }, 4000);
    return () => {
      stop = true;
      window.clearInterval(t);
    };
  }, []);

  return (
    <div className="auth pending-device">
      <section className="auth-hero">
        <Emblem className="hero-emblem" />
        <p className="tagline">Aparelho novo. Antes de abrir suas conversas, confirme que ele é seu.</p>
      </section>
      <div className="auth-form">
        {way === "ask" && (
          <>
            <h2>Aprove por outro aparelho</h2>
            <p className="lead">
              Abra o Osted em um aparelho onde você já está conectado. Vai aparecer um pedido de aprovação. Confira se o código lá é este:
            </p>
            <p className="approval-code" aria-label="Código de aprovação">{code}</p>
            <p className="hint">{asked ? "Pedido enviado. Esta tela segue sozinha quando você aprovar." : "Enviando o pedido…"}</p>
            <button
              type="button"
              className="btn quiet"
              onClick={() => messageCrypto.askApproval().then(() => setAsked(true)).catch((e) => setError(errText(e)))}
            >
              Pedir de novo
            </button>
            <button type="button" className="btn quiet" onClick={() => setWay("code")}>
              Usar o código de recuperação
            </button>
          </>
        )}
        {way === "code" && <RecoveryForm onBack={() => setWay("ask")} onLost={() => setWay("reset")} />}
        {way === "reset" && <ResetForm onBack={() => setWay("code")} />}
        {error && <p className="error">{error}</p>}
        <button type="button" className="btn quiet" onClick={onLogout}>
          Sair
        </button>
      </div>
    </div>
  );
}

function RecoveryForm({ onBack, onLost }: { onBack: () => void; onLost: () => void }) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await messageCrypto.useRecoveryCode(code);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit}>
      <h2>Código de recuperação</h2>
      <p className="lead">É o código que o Osted mostrou quando você criou a conta (8 grupos de 4 letras e números).</p>
      <label>
        Código
        <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="ABCD-1234-…" autoComplete="off" spellCheck={false} autoFocus required />
      </label>
      {error && <p className="error">{error}</p>}
      <button className="btn primary big" disabled={busy}>
        {busy ? "Conferindo…" : "Confirmar"}
      </button>
      <button type="button" className="btn quiet" onClick={onBack}>
        Voltar
      </button>
      <button type="button" className="btn quiet danger" onClick={onLost}>
        Perdi o código e todos os aparelhos
      </button>
    </form>
  );
}

function ResetForm({ onBack }: { onBack: () => void }) {
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await messageCrypto.resetIdentity(password, totp);
    } catch (e) {
      setError(errText(e));
      setPassword("");
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit}>
      <h2>Começar uma identidade nova</h2>
      <p className="lead">
        Use só se você perdeu todos os aparelhos e o código de recuperação. Suas mensagens antigas continuam fechadas para este aparelho,
        seus outros aparelhos são desconectados e seus amigos veem um aviso de que sua identidade mudou.
      </p>
      <label>
        Senha
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </label>
      <label>
        Código do app autenticador (se você usa)
        <input value={totp} onChange={(e) => setTotp(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={11} />
      </label>
      <label className="check">
        <input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} /> Entendi que meus amigos vão ver um aviso
      </label>
      {error && <p className="error">{error}</p>}
      <button className="btn danger big" disabled={busy || !sure}>
        {busy ? "Criando…" : "Criar identidade nova"}
      </button>
      <button type="button" className="btn quiet" onClick={onBack}>
        Voltar
      </button>
    </form>
  );
}

// ---------------------------------------------------------------- recovery code

function RecoveryCodeOnce() {
  useDeviceStatus();
  const [code, setCode] = useState<string | null>(null);
  useEffect(() => {
    const check = () => {
      if (messageCrypto.recoveryCode) {
        setCode(messageCrypto.recoveryCode);
        messageCrypto.recoveryCode = null;
      }
    };
    check();
    return messageCrypto.subscribe(check);
  }, []);
  if (!code) return null;
  return <RecoveryCodeModal code={code} onDone={() => setCode(null)} />;
}

export function RecoveryCodeModal({ code, onDone }: { code: string; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);
  return (
    <div className="modal-backdrop">
      <div className="modal" role="dialog" aria-modal aria-label="Código de recuperação">
        <h2>Guarde seu código de recuperação</h2>
        <p className="lead">
          Ele abre suas conversas num aparelho novo se você perder todos os outros. Anote num papel ou num gerenciador de senhas. O Osted não
          guarda uma cópia que ele consiga ler, então ninguém consegue te mandar de novo.
        </p>
        <p className="recovery-code">{code}</p>
        <button
          className="btn quiet"
          onClick={() =>
            navigator.clipboard
              .writeText(code)
              .then(() => setCopied(true))
              .catch(() => {})
          }
        >
          {copied ? "Copiado" : "Copiar"}
        </button>
        <label className="check">
          <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} /> Anotei em um lugar seguro
        </label>
        <button className="btn primary" disabled={!saved} onClick={onDone}>
          Pronto
        </button>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- old device: someone asks to get in

export function ApprovalPrompt({ request, onClose }: { request: ApprovalRequest; onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function approve() {
    setBusy(true);
    setError("");
    try {
      await messageCrypto.approve(request);
      onClose();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="modal-backdrop">
      <div className="modal" role="dialog" aria-modal aria-label="Aprovar aparelho">
        <h2>Um aparelho novo quer entrar na sua conta</h2>
        <p className="lead">
          {request.device_name ? <strong>{request.device_name}</strong> : "Um aparelho"} pede acesso às suas conversas. Só aprove se foi você
          e se o código na tela dele for este:
        </p>
        <p className="approval-code">{request.code}</p>
        <p className="hint">Código diferente ou não foi você? Recuse e troque sua senha na aba Segurança.</p>
        {error && <p className="error">{error}</p>}
        <div className="row-actions">
          <button className="btn quiet" onClick={onClose} disabled={busy}>
            Recusar
          </button>
          <button className="btn primary" onClick={() => void approve()} disabled={busy}>
            {busy ? "Aprovando…" : "É meu, aprovar"}
          </button>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- someone's identity changed

export function IdentityChangedBanner({ names }: { names: Record<string, string> }) {
  const changed = useSyncExternalStore(
    (fn) => pins.subscribe(fn),
    () => pins.changed,
  );
  const [, force] = useState(0);
  if (changed.size === 0) return null;
  const uids = [...changed.keys()];
  const list = (us: string[]) => us.map((u) => names[u] ?? "alguém").join(", ");
  const wasVerified = uids.filter((u) => pins.wasVerified(u));
  return (
    <div className={"trust-banner" + (wasVerified.length ? " strong" : "")} role="alert">
      <LockIcon />
      <span>
        A identidade de {list(uids)} mudou. Pode ser um aparelho novo depois de perder os antigos, ou alguém tentando se passar pela pessoa.
        Confirme com ela por outro meio antes de continuar. Até lá, você não manda mensagens para ela.
        {wasVerified.length > 0 && (
          <strong>
            {" "}
            Você já tinha verificado {list(wasVerified)}. Desconfie: só aceite depois de ouvir da própria pessoa que ela trocou de identidade.
          </strong>
        )}
      </span>
      {uids.map((u) => (
        <button
          key={u}
          className="btn quiet"
          onClick={() => {
            messageCrypto.acceptIdentity(u);
            force((n) => n + 1);
          }}
        >
          Confirmei com {names[u] ?? "a pessoa"}
        </button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- Security tab

export function TrustSettings({ myId }: { myId: string }) {
  const [waiting, setWaiting] = useState<ApprovalRequest[] | null>(null);
  const [mine, setMine] = useState("");
  const [prompt, setPrompt] = useState<ApprovalRequest | null>(null);
  const [newCode, setNewCode] = useState<string | null>(null);
  const [error, setError] = useState("");

  const load = () => messageCrypto.waitingDevices().then(setWaiting).catch((e) => setError(errText(e)));
  useEffect(() => {
    void load();
    const pub = pins.pinned(myId);
    if (pub) void identityCode(pub).then(setMine);
  }, [myId]);

  return (
    <div className="trust-settings">
      <h3>Sua identidade</h3>
      <p className="lead">
        Seus aparelhos aprovados assinam tudo o que você manda. Para ter certeza de que ninguém se passa por você, um amigo pode comparar
        este código com o que aparece no perfil dele para você.
      </p>
      {mine && <p className="identity-code">{mine}</p>}
      {waiting && waiting.length > 0 && (
        <>
          <h3>Esperando aprovação</h3>
          <ul className="sessions">
            {waiting.map((w) => (
              <li key={w.session_id}>
                <div>
                  <strong>{w.device_name || "Aparelho sem nome"}</strong>
                  <p className="hint">Código {w.code}</p>
                </div>
                <button className="btn quiet" onClick={() => setPrompt(w)}>
                  Revisar
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
      <button
        className="btn quiet"
        onClick={() =>
          messageCrypto
            .newRecoveryCode()
            .then(setNewCode)
            .catch((e) => setError(errText(e)))
        }
      >
        Gerar novo código de recuperação
      </button>
      {error && <p className="error">{error}</p>}
      {prompt && (
        <ApprovalPrompt
          request={prompt}
          onClose={() => {
            setPrompt(null);
            void load();
          }}
        />
      )}
      {newCode && <RecoveryCodeModal code={newCode} onDone={() => setNewCode(null)} />}
    </div>
  );
}

/** A friend's identity as numbers, shown on their profile, with the verified state. */
export function IdentityCode({ userId }: { userId: string }) {
  usePins();
  const [pub, setPub] = useState("");
  const [code, setCode] = useState("");
  useEffect(() => {
    let alive = true;
    const pinned = pins.pinned(userId);
    const get = pinned ? Promise.resolve(pinned) : messageCrypto.identityOf(userId);
    void get.then(async (p) => {
      if (!alive || !p) return;
      setPub(p);
      setCode(await identityCode(p));
    });
    return () => {
      alive = false;
    };
  }, [userId]);
  if (!code) return null;
  const mine = userId === pins.me;
  const verified = pins.verified(userId);
  return (
    <div className="identity-check">
      <p className="identity-code small" title="Compare com o código que a pessoa vê na aba Segurança dela.">
        <LockIcon /> {code}
      </p>
      {!mine &&
        (verified ? (
          <p className="verified-line">
            <VerifiedIcon size={14} /> Verificada por você
            <button className="link" onClick={() => pins.unverify(userId)}>
              Desmarcar
            </button>
          </p>
        ) : (
          <>
            <p className="hint">
              Ainda não verificada. Peça para a pessoa ler o código da aba Segurança dela, pessoalmente ou numa ligação, ou confiram juntos o
              código de uma call.
            </p>
            <button
              className="btn quiet"
              onClick={() => {
                pins.check(userId, pub);
                pins.verify(userId, pub);
              }}
            >
              O código é igual, marcar como verificada
            </button>
          </>
        ))}
    </div>
  );
}

/** Small mark next to the name of someone the user verified. */
export function VerifiedMark({ userId }: { userId: string }) {
  usePins();
  if (!pins.verified(userId)) return null;
  return (
    <span className="verified-mark" title="Você conferiu o código de identidade desta pessoa.">
      <VerifiedIcon size={13} />
    </span>
  );
}
