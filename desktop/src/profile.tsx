import { TrustSettings } from "./devicetrust";
import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { NotifySettings } from "./notifysettings";
import { api, ipc, LoggedOut } from "./ipc";
import { accent, ACCENT_NAMES, ACCENTS, Avatar, Bars, type Person } from "./ui";
import { applyTheme, savedTheme, THEMES } from "./theme";
import { buildReport, type DiagExtra } from "./diag";
import { TwoFactor } from "./twofactor";

export type Me = Person & { email: string; session_id: string; bio: string; status: string; can_create_guilds?: boolean; is_admin?: boolean; totp_enabled?: boolean; owner_needs_2fa?: boolean };

/** Profile card: accent banner with the sound-bar mark, avatar, name, status, bio. */
export function ProfileCard({ person, compact }: { person: Person; compact?: boolean }) {
  return (
    <div className={"profile-card" + (compact ? " compact" : "")} style={{ "--accent": accent(person.accent) } as CSSProperties}>
      <div className="profile-banner">
        <Bars count={14} className="banner-bars" />
      </div>
      <div className="profile-body">
        <Avatar person={person} size={compact ? 72 : 88} ring />
        <h3 className="profile-name">{person.username}</h3>
        {person.status && <p className="profile-status">{person.status}</p>}
        {person.bio && <p className="profile-bio">{person.bio}</p>}
      </div>
    </div>
  );
}

type Session = { id: string; device_name: string; created_at: string; last_seen_at: string; current: boolean };

export type SettingsTab = "perfil" | "aparencia" | "audio" | "avisos" | "sessoes" | "sobre";

export function SettingsModal({
  me,
  onSaved,
  onClose,
  onLoggedOut,
  devices,
  initialTab = "perfil",
  diagnostics,
}: {
  me: Me;
  onSaved: (m: Me) => void;
  onClose: () => void;
  onLoggedOut: () => void;
  /** The microphone, speaker and camera panel. */
  devices: ReactNode;
  initialTab?: SettingsTab;
  /** What the "Sobre" tab reports: version and the state of the call. */
  diagnostics: () => Promise<DiagExtra>;
}) {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [draft, setDraft] = useState({ accent: me.accent, status: me.status, bio: me.bio });
  const [avatar, setAvatar] = useState(me.avatar);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const [sessions, setSessions] = useState<Session[] | null>(null);
  // Kept here: this modal was opened with the profile as it was at that moment.
  const [totpOn, setTotpOn] = useState(!!me.totp_enabled);
  const file = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  useEffect(() => {
    if (tab === "sessoes" && !sessions) api<Session[]>("GET", "/v1/sessions").then(setSessions).catch(fail);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  function fail(e: unknown) {
    if (e instanceof LoggedOut) onLoggedOut();
    else setError((e as Error).message);
  }

  async function pickAvatar(f: File | undefined) {
    if (!f) return;
    setError("");
    if (f.size > 5 * 1024 * 1024) return setError("A imagem pode ter no máximo 5 MB.");
    setBusy(true);
    try {
      const buf = new Uint8Array(await f.arrayBuffer());
      let bin = "";
      for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
      const r = await ipc.uploadAvatar(btoa(bin));
      if (r.status >= 400) throw new Error((r.body as { message?: string })?.message ?? "Não foi possível enviar a imagem.");
      const hash = (r.body as { avatar: string }).avatar;
      setAvatar(hash);
      onSaved({ ...me, ...draft, avatar: hash });
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
      if (file.current) file.current.value = "";
    }
  }

  async function removeAvatar() {
    setBusy(true);
    try {
      await api("DELETE", "/v1/users/@me/avatar");
      setAvatar(null);
      onSaved({ ...me, ...draft, avatar: null });
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    setBusy(true);
    setError("");
    try {
      const p = await api<Person & { bio: string; status: string }>("PATCH", "/v1/users/@me", draft);
      onSaved({ ...me, ...p });
      setSaved(true);
      window.setTimeout(() => setSaved(false), 1800);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  const preview: Person = { ...me, ...draft, avatar };

  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="settings" role="dialog" aria-modal aria-label="Configurações">
        <nav className="settings-tabs">
          <button className={tab === "perfil" ? "on" : ""} onClick={() => setTab("perfil")}>Seu perfil</button>
          <button className={tab === "aparencia" ? "on" : ""} onClick={() => setTab("aparencia")}>Aparência</button>
          <button className={tab === "audio" ? "on" : ""} onClick={() => setTab("audio")}>Áudio e vídeo</button>
          <button className={tab === "avisos" ? "on" : ""} onClick={() => setTab("avisos")}>Notificações</button>
          <button className={tab === "sessoes" ? "on" : ""} onClick={() => setTab("sessoes")}>Segurança</button>
          <button className={tab === "sobre" ? "on" : ""} onClick={() => setTab("sobre")}>Sobre</button>
          <button className="settings-close" onClick={onClose} aria-label="Fechar">Fechar</button>
        </nav>

        {tab === "perfil" ? (
          <div className="settings-profile">
            <div className="settings-preview">
              <ProfileCard person={preview} />
              <p className="hint">É assim que as pessoas dos seus servidores veem você.</p>
            </div>
            <div className="settings-form">
              <section>
                <h4>Foto</h4>
                <div className="row">
                  <button className="btn" disabled={busy} onClick={() => file.current?.click()}>
                    {avatar ? "Trocar foto" : "Escolher foto"}
                  </button>
                  {avatar && (
                    <button className="btn quiet" disabled={busy} onClick={removeAvatar}>
                      Remover
                    </button>
                  )}
                  <input ref={file} type="file" accept="image/png,image/jpeg,image/gif" hidden onChange={(e) => pickAvatar(e.target.files?.[0])} />
                </div>
                <p className="hint">PNG, JPEG ou GIF até 5 MB. A imagem é recortada em quadrado e a localização e os dados da câmera são apagados.</p>
              </section>
              <section>
                <h4>Sua cor</h4>
                <div className="swatches" role="radiogroup" aria-label="Sua cor">
                  {ACCENTS.map((c, i) => (
                    <button
                      key={c}
                      role="radio"
                      aria-checked={draft.accent === i}
                      aria-label={ACCENT_NAMES[i]}
                      title={ACCENT_NAMES[i]}
                      className={"swatch" + (draft.accent === i ? " on" : "")}
                      style={{ "--c": c } as CSSProperties}
                      onClick={() => setDraft({ ...draft, accent: i })}
                    />
                  ))}
                </div>
              </section>
              <section>
                <label>
                  <h4>Status</h4>
                  <input value={draft.status} maxLength={60} placeholder="Ex.: gravando um podcast" onChange={(e) => setDraft({ ...draft, status: e.target.value })} />
                </label>
              </section>
              <section>
                <label>
                  <h4>Sobre você <span className="counter">{draft.bio.length}/190</span></h4>
                  <textarea value={draft.bio} maxLength={190} rows={3} onChange={(e) => setDraft({ ...draft, bio: e.target.value })} />
                </label>
              </section>
              {error && <p className="error">{error}</p>}
              <div className="row end">
                {saved && <span className="saved">Perfil salvo</span>}
                <button className="btn primary" disabled={busy} onClick={save}>
                  Salvar perfil
                </button>
              </div>
            </div>
          </div>
        ) : tab === "aparencia" ? (
          <Appearance />
        ) : tab === "audio" ? (
          <div className="settings-audio">{devices}</div>
        ) : tab === "avisos" ? (
          <NotifySettings />
        ) : tab === "sobre" ? (
          <About diagnostics={diagnostics} />
        ) : (
          <div className="settings-sessions">
            <TwoFactor
              enabled={totpOn}
              onChange={(on) => {
                setTotpOn(on);
                onSaved({ ...me, ...draft, avatar, totp_enabled: on, owner_needs_2fa: !!me.is_admin && !on });
              }}
            />
            <TrustSettings myId={me.id} />
            <h3>Dispositivos conectados</h3>
            <p className="lead">Cada dispositivo tem uma chave própria. Se algum aparelho aqui não for seu, encerre o acesso dele: a desconexão é imediata.</p>
            {!sessions && <p className="hint">Carregando…</p>}
            <ul className="sessions">
              {sessions?.map((s) => (
                <li key={s.id}>
                  <div>
                    <strong>{s.device_name || "Dispositivo sem nome"}</strong>
                    {s.current && <span className="tag">este aparelho</span>}
                    <p className="hint">Último uso em {new Date(s.last_seen_at).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" })}</p>
                  </div>
                  {!s.current && (
                    <button
                      className="btn quiet danger"
                      onClick={() =>
                        api("DELETE", `/v1/sessions/${s.id}`)
                          .then(() => setSessions((all) => all?.filter((x) => x.id !== s.id) ?? null))
                          .catch(fail)
                      }
                    >
                      Encerrar
                    </button>
                  )}
                </li>
              ))}
            </ul>
            {error && <p className="error">{error}</p>}
            <button className="btn danger" onClick={() => api("POST", "/v1/auth/logout-all").then(onLoggedOut).catch(fail)}>
              Sair de todos os dispositivos
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

function Appearance() {
  const [theme, setTheme] = useState(savedTheme);
  return (
    <div className="settings-audio">
      <p className="lead">Escolha as cores do app. Só muda no seu computador.</p>
      <div className="themes" role="radiogroup" aria-label="Tema">
        {THEMES.map((t) => (
          <button
            key={t.id}
            role="radio"
            aria-checked={theme === t.id}
            className={"theme-card" + (theme === t.id ? " on" : "")}
            onClick={() => {
              applyTheme(t.id);
              setTheme(t.id);
            }}
          >
            <span className="theme-swatch" aria-hidden>
              {t.swatch.map((c) => (
                <span key={c} style={{ background: c }} />
              ))}
            </span>
            <strong>{t.label}</strong>
            <small>{t.detail}</small>
          </button>
        ))}
      </div>
    </div>
  );
}

/** Version, and a report to paste in a chat when something goes wrong. */
function About({ diagnostics }: { diagnostics: () => Promise<DiagExtra> }) {
  const [version, setVersion] = useState("");
  const [report, setReport] = useState("");
  const [copied, setCopied] = useState(false);
  const box = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    diagnostics().then((d) => setVersion(d.version)).catch(() => {});
  }, [diagnostics]);

  async function copy() {
    const text = await buildReport(await diagnostics());
    setReport(text);
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    } catch {
      // No clipboard here: the text is shown below, selected, for Ctrl+C.
      window.setTimeout(() => box.current?.select(), 0);
    }
  }

  return (
    <div className="settings-about">
      <p className="about-version">
        Osted <strong>{version || "…"}</strong>
      </p>
      <h3>Algo deu errado?</h3>
      <p className="lead">
        Copie o diagnóstico e mande para quem cuida do Osted. Ele tem a versão, o sistema, a conexão, os nomes dos
        seus dispositivos de áudio e os últimos erros. Não leva mensagens, senhas nem chaves, e nada é enviado
        sozinho: você escolhe para quem mandar.
      </p>
      <button className="btn primary" onClick={() => void copy()}>
        {copied ? "Copiado" : "Copiar diagnóstico"}
      </button>
      {report && <textarea ref={box} className="diag" readOnly value={report} rows={10} aria-label="Diagnóstico" />}
    </div>
  );
}
