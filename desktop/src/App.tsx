import {
  Fragment,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type FormEvent,
  type ReactNode,
} from "react";
import { api, ApiError, ipc, LoggedOut, TotpRequired, type Identity } from "./ipc";
import * as pw from "./password";
import { ApprovalPrompt, DeviceGate, IdentityChangedBanner, IdentityCode, usePins, VerifiedMark } from "./devicetrust";
import type { ApprovalRequest } from "./msgcrypto";
import { Gateway, type GatewayEvent } from "./gateway";
import { renderMarkdown } from "./markdown";
import { explainCallError, SCREEN_MODES, Voice, type CameraTile, type NetStats, type Participant, type Quality, type ScreenMode, type ScreenTile } from "./voice";
import { DevicesPanel } from "./devices";
import {
  has,
  P,
  type Channel,
  type Guild,
  type GuildDetail,
  type Member,
  type Message,
  type Attachment,
} from "./types";
import {
  accent,
  Avatar,
  Bars,
  BellIcon,
  BellOffIcon,
  CameraIcon,
  CameraOffIcon,
  cheer,
  ClipIcon,
  CloseIcon,
  Emblem,
  Mascot,
  HashIcon,
  LeaveIcon,
  LockIcon,
  MicIcon,
  MicOffIcon,
  GearIcon,
  PlusIcon,
  ScreenIcon,
  SendIcon,
  setApiBase,
  SpeakerIcon,
  SpeakerOffIcon,
  TrashIcon,
  VerifiedIcon,
  type Person,
} from "./ui";
import { ProfileCard, SettingsModal, type Me, type SettingsTab } from "./profile";
import type { DiagExtra } from "./diag";
import { AttachmentList, Lightbox, PendingTray, usePendingUploads } from "./attachments";
import { cleanText, IdentityChanged, mentionsOf, messageCrypto } from "./msgcrypto";
import { pins } from "./identity";
import { channelLevel, mentionsMe, onNotifyPrefs, setChannelLevel, showAlert, wantsAlert, type Level } from "./notify";
import { PendingAccounts, usePendingAccounts } from "./admin";

// ---------------------------------------------------------------- root

export default function App() {
  const [id, setId] = useState<Identity | null>(null);
  const [phase, setPhase] = useState<"loading" | "auth" | "app">("loading");
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    // Only a real "session ended" answer goes to the login screen. If the server
    // is restarting (a deploy) or the internet is down, keep the saved session
    // and try again, instead of making everyone log in.
    let stop = false;
    let timer = 0;
    let attempt = 0;
    const tryResume = () =>
      ipc
        .resume()
        .then((i) => {
          if (stop) return;
          setId(i);
          setPhase("app");
        })
        .catch((e) => {
          if (stop) return;
          if (e instanceof LoggedOut) return setPhase("auth");
          setOffline(true);
          const wait = Math.min(15_000, 2000 * 2 ** attempt++);
          timer = window.setTimeout(tryResume, wait);
        });
    ipc
      .config()
      .then((c) => setApiBase(c.api_url))
      .catch(() => {})
      .finally(tryResume);
    return () => {
      stop = true;
      window.clearTimeout(timer);
    };
  }, []);

  const loggedOut = useCallback(() => {
    setId(null);
    setPhase("auth");
  }, []);

  if (phase === "loading")
    return (
      <div className="splash">
        <Mascot size={132} className="bob" />
        <Bars count={7} className="bars-live" />
        {offline && (
          <p className="splash-note">
            Sem resposta do servidor. Tentando reconectar…
          </p>
        )}
      </div>
    );
  if (phase === "auth" || !id)
    return (
      <AuthScreen
        onLogin={(i) => {
          setId(i);
          setPhase("app");
        }}
      />
    );
  return (
    <DeviceGate id={id} onLogout={() => void ipc.logout().finally(loggedOut)}>
      <Shell id={id} onLoggedOut={loggedOut} />
    </DeviceGate>
  );
}

// ---------------------------------------------------------------- auth

function AuthScreen({ onLogin }: { onLogin: (id: Identity) => void }) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");
  const [busy, setBusy] = useState(false);
  /** Two-step sign-in: the password was right, now the code from the phone. */
  const [needCode, setNeedCode] = useState(false);
  const [code, setCode] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setInfo("");
    setBusy(true);
    try {
      if (mode === "register") {
        await pw.register(username, email, password);
        try {
          onLogin(await pw.login(email, password));
        } catch {
          // New accounts wait for the owner's approval before the first sign-in.
          setMode("login");
          setInfo("Conta criada! Agora o dono do Osted precisa aprovar seu acesso. Quando ele aprovar, é só entrar com seu e-mail e senha.");
        }
        return;
      }
      onLogin(await pw.login(email, password, needCode ? code.trim() : undefined));
      pw.forgetPrehash();
      setPassword("");
    } catch (err) {
      if (err instanceof TotpRequired) {
        setNeedCode(true); // keep the password in memory for the second step
        return;
      }
      setError((err as Error).message);
      setCode("");
      if (!needCode) setPassword("");
    } finally {
      setBusy(false);
    }
  }

  function backToPassword() {
    setNeedCode(false);
    setCode("");
    setPassword("");
    setError("");
    pw.forgetPrehash();
  }

  if (needCode) {
    return (
      <div className="auth">
        <section className="auth-hero">
          <h1 className="sr-only">Osted</h1>
          <Emblem className="hero-emblem" />
          <p className="tagline">Voz limpa, tela compartilhada e conversas que ficam só entre vocês.</p>
        </section>
        <form className="auth-form" onSubmit={submit}>
          <h2>Verificação em duas etapas</h2>
          <label>
            Código do app autenticador
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoComplete="one-time-code"
              inputMode="numeric"
              placeholder="123 456"
              maxLength={11}
              autoFocus
              required
            />
          </label>
          <p className="hint">Perdeu o celular? Digite um dos seus códigos de recuperação (como k7m2-qx9d).</p>
          {error && <p className="error">{error}</p>}
          <button className="btn primary big" disabled={busy}>
            {busy ? "Entrando…" : "Entrar"}
          </button>
          <button type="button" className="btn quiet" onClick={backToPassword}>
            Voltar
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="auth">
      <section className="auth-hero">
        <h1 className="sr-only">Osted</h1>
        <Emblem className="hero-emblem" />
        <p className="tagline">
          Voz limpa, tela compartilhada e conversas que ficam só entre vocês.
        </p>
      </section>
      <form className="auth-form" onSubmit={submit}>
        <h2>{mode === "login" ? "Bem-vindo de volta" : "Crie sua conta"}</h2>
        {mode === "register" && (
          <label>
            Nome de usuário
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              maxLength={32}
              required
            />
          </label>
        )}
        <label>
          E-mail
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="email"
            maxLength={254}
            required
          />
        </label>
        <label>
          Senha
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete={
              mode === "login" ? "current-password" : "new-password"
            }
            minLength={8}
            maxLength={128}
            required
          />
        </label>
        {mode === "register" && (
          <p className="hint">
            Use uma frase longa, com 8 caracteres ou mais. Senhas que já vazaram
            são recusadas.
          </p>
        )}
        {info && <p className="info">{info}</p>}
        {error && <p className="error">{error}</p>}
        <button className="btn primary big" disabled={busy}>
          {busy ? "Entrando…" : mode === "login" ? "Entrar" : "Criar conta"}
        </button>
        <button
          type="button"
          className="btn quiet"
          onClick={() => {
            setMode(mode === "login" ? "register" : "login");
            setError("");
            setInfo("");
          }}
        >
          {mode === "login" ? "Ainda não tenho conta" : "Já tenho conta"}
        </button>
      </form>
      {/* Also here: a bug that blocks the login can be fixed by updating. */}
      <div className="auth-update">
        <UpdateButton />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- shell

function Shell({ id, onLoggedOut }: { id: Identity; onLoggedOut: () => void }) {
  // This login's key for end-to-end encrypted messages (msgcrypto.ts).
  useMemo(() => void messageCrypto.start(id), [id]);
  const [guilds, setGuilds] = useState<Guild[]>([]);
  const [guildId, setGuildId] = useState<string | null>(null);
  const [detail, setDetail] = useState<GuildDetail | null>(null);
  const [members, setMembers] = useState<Member[]>([]);
  const [channelId, setChannelId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Record<string, Message[]>>({});
  const messagesRef = useRef(messages);
  messagesRef.current = messages;
  const [people, setPeople] = useState<Record<string, Person>>({});
  const [me, setMe] = useState<Me | null>(null);
  // Owner functions need two-step sign-in (server: ownerHas2FA); until then there is nothing to list.
  const pending = usePendingAccounts(!!me?.is_admin && !me.owner_needs_2fa);
  const [online, setOnline] = useState(false);
  const wasConnected = useRef(false);
  const [modal, setModal] = useState<ReactNode>(null);
  const [approval, setApproval] = useState<ApprovalRequest | null>(null);
  const [voiceChannel, setVoiceChannel] = useState<string | null>(null);
  // The call's room name, kept when you look at another server during the call.
  const callNameRef = useRef<string>("");
  const [screenMenu, setScreenMenu] = useState(false);
  const [seat, setSeat] = useState<string | null>(null); // whose volume panel is open
  const [, bump] = useState(0);
  const audioRoot = useRef<HTMLDivElement>(null);
  const voiceRef = useRef<Voice | null>(null);
  const guildRef = useRef<string | null>(null);
  guildRef.current = guildId;
  const channelRef = useRef(channelId);
  channelRef.current = channelId;
  const peopleRef = useRef(people);
  peopleRef.current = people;
  const guildsRef = useRef(guilds);
  guildsRef.current = guilds;
  const detailRef = useRef(detail);
  detailRef.current = detail;
  // Mentions not seen yet, per channel (and which server it is in), only on this PC.
  const [unread, setUnread] = useState<Record<string, { n: number; guild: string | null }>>({});
  const clearUnread = useCallback((cid: string | null) => {
    if (!cid) return;
    setUnread((u) => {
      if (!u[cid]) return u;
      const { [cid]: _, ...rest } = u;
      return rest;
    });
  }, []);
  useEffect(() => clearUnread(channelId), [channelId, clearUnread]);
  useEffect(() => onNotifyPrefs(() => bump((n) => n + 1)), []);
  useEffect(() => {
    const seen = () => clearUnread(channelRef.current);
    window.addEventListener("focus", seen);
    return () => window.removeEventListener("focus", seen);
  }, [clearUnread]);
  /** A new message from someone else: maybe a notification, sound and mention counter. */
  const noteArrival = (m: Message, gid: string | null) => {
    const meId = id.user_id;
    if (!wantsAlert(m, meId)) return;
    const looking = document.hasFocus() && channelRef.current === m.channel_id;
    if (looking) return;
    const ch = detailRef.current?.channels.find((c) => c.id === m.channel_id);
    const guild = gid ?? (ch ? guildRef.current : null);
    if (mentionsMe(m, meId)) {
      setUnread((u) => ({ ...u, [m.channel_id]: { n: (u[m.channel_id]?.n ?? 0) + 1, guild } }));
    }
    const g = guildsRef.current.find((x) => x.id === guild);
    const where = ch ? `#${ch.name}${g && guildsRef.current.length > 1 ? ` em ${g.name}` : ""}` : (g?.name ?? "");
    const text = m.content.replace(/<@([0-9a-fA-F-]{36})>/g, (_, u: string) => "@" + (peopleRef.current[u.toLowerCase()]?.username ?? "alguém"));
    showAlert({ ...m, content: text }, where, meId, false);
  };

  const handleError = useCallback(
    (e: unknown) => {
      if (e instanceof LoggedOut) onLoggedOut();
      else
        setModal(
          <Notice text={explainCallError(e)} onClose={() => setModal(null)} />,
        );
    },
    [onLoggedOut],
  );

  const remember = useCallback((list: Person[]) => {
    setPeople((all) => {
      const next = { ...all };
      for (const p of list) next[p.id] = { ...next[p.id], ...p };
      return next;
    });
  }, []);

  const loadGuilds = useCallback(async () => {
    const gs = await api<Guild[]>("GET", "/v1/guilds");
    setGuilds(gs);
    setGuildId((cur) =>
      cur && gs.some((g) => g.id === cur) ? cur : (gs[0]?.id ?? null),
    );
  }, []);

  const loadDetail = useCallback(
    async (gid: string) => {
      const [d, ms] = await Promise.all([
        api<GuildDetail>("GET", `/v1/guilds/${gid}`),
        api<Member[]>("GET", `/v1/guilds/${gid}/members`),
      ]);
      if (guildRef.current !== gid) return;
      setDetail(d);
      setMembers(ms);
      remember(ms);
      setChannelId((cur) =>
        cur && d.channels.some((c) => c.id === cur)
          ? cur
          : (d.channels.find((c) => c.kind === 1)?.id ?? null),
      );
    },
    [remember],
  );

  useEffect(() => {
    let gw: Gateway | null = null;
    let stop = false;
    ipc.config().then((cfg) => {
      if (stop) return;
      gw = new Gateway(cfg.gateway_url, () => {
        voiceRef.current?.leave();
        onLoggedOut();
      });
      gw.on((e: GatewayEvent) => onEvent(e));
      gw.start();
    });
    // Back online, or the PC just woke up (a 5 s timer that fired 20 s+ late):
    // reconnect chat and call now instead of waiting.
    const wake = () => {
      gw?.reconnectNow();
      voiceRef.current?.rejoinNow();
    };
    let last = Date.now();
    const tick = window.setInterval(() => {
      const now = Date.now();
      if (now - last > 20_000) wake();
      last = now;
    }, 5000);
    window.addEventListener("online", wake);
    return () => {
      stop = true;
      gw?.stop();
      window.clearInterval(tick);
      window.removeEventListener("online", wake);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function onEvent(e: GatewayEvent) {
    switch (e.op) {
      case "READY":
        setOnline(true);
        // Reconnected after a gap: fetch what was missed while offline.
        if (wasConnected.current) {
          setMessages({});
          if (guildRef.current) loadDetail(guildRef.current).catch(() => {});
        }
        wasConnected.current = true;
        break;
      case "DISCONNECTED":
        setOnline(false);
        break;
      case "MESSAGE_CREATE": {
        // Arrives encrypted: open it first, then show it.
        const gid = typeof e.d.guild_id === "string" ? (e.d.guild_id as string) : null;
        void messageCrypto.decrypt(e.d.message as Message).then((m) => {
          setMessages((all) => {
            const list = all[m.channel_id];
            if (!list || list.some((x) => x.id === m.id)) return all;
            return { ...all, [m.channel_id]: [...list, m].slice(-500) };
          });
          noteArrival(m, gid);
        });
        break;
      }
      case "MESSAGE_UPDATE": {
        const d = e.d as { id: string; channel_id: string; content: string; epoch: number };
        const old = messagesRef.current[d.channel_id]?.find((m) => m.id === d.id);
        if (!old) break;
        void messageCrypto
          .decrypt({ ...old, content: d.content, epoch: d.epoch, attachments: old.attachments })
          .then((m) =>
            setMessages((all) => {
              const list = all[d.channel_id];
              if (!list) return all;
              return { ...all, [d.channel_id]: list.map((x) => (x.id === d.id ? { ...m, edited_at: new Date().toISOString() } : x)) };
            }),
          );
        break;
      }
      case "E2EE_EPOCH":
        messageCrypto.invalidate(e.d.channel_id);
        break;
      case "MESSAGE_DELETE":
        setMessages((all) => {
          const list = all[e.d.channel_id];
          if (!list) return all;
          return {
            ...all,
            [e.d.channel_id]: list.filter((m) => m.id !== e.d.id),
          };
        });
        break;
      case "USER_UPDATE": {
        const p: Person = e.d;
        remember([p]);
        setMembers((ms) =>
          ms.map((m) =>
            m.id === p.id ? { ...m, ...p, status: p.status ?? m.status } : m,
          ),
        );
        setMe((cur) =>
          cur && cur.id === p.id ? ({ ...cur, ...p } as Me) : cur,
        );
        break;
      }
      case "GUILD_UPDATE":
        if (e.d.guild_id === guildRef.current)
          loadDetail(e.d.guild_id).catch(handleError);
        loadGuilds().catch(handleError);
        break;
      case "GUILD_MEMBERS_UPDATE":
        // Who can read each channel changed: encryption must use fresh device lists.
        messageCrypto.invalidateAll();
        if (e.d.guild_id === guildRef.current) {
          const gid = e.d.guild_id as string;
          api<Member[]>("GET", `/v1/guilds/${gid}/members`)
            .then((ms) => {
              if (guildRef.current !== gid) return;
              setMembers(ms);
              remember(ms);
            })
            .catch(handleError);
        }
        break;
      case "DEVICE_APPROVAL_REQUEST":
        // A new device of this account wants in (see devicetrust.tsx).
        if (messageCrypto.status.kind === "ready") {
          void messageCrypto
            .describeRequest(e.d as { session_id: string; device_name?: string; public_key: string; sign_key: string })
            .then(setApproval)
            .catch(() => {});
        }
        break;
      case "DEVICE_APPROVED":
        void messageCrypto.pickUpApproval().catch(() => {});
        break;
      case "IDENTITY_CHANGED":
        // A friend reset their identity: the next send rechecks every device.
        messageCrypto.invalidateAll();
        break;
      case "GUILD_DELETE":
        loadGuilds().catch(handleError);
        if (e.d.guild_id === guildRef.current) setDetail(null);
        break;
    }
  }

  useEffect(() => {
    loadGuilds().catch(handleError);
    api<Me>("GET", "/v1/users/@me")
      .then((m) => {
        setMe(m);
        remember([m]);
      })
      .catch(handleError);
  }, [loadGuilds, handleError, remember]);

  useEffect(() => {
    setDetail(null);
    setMembers([]);
    if (guildId) loadDetail(guildId).catch(handleError);
  }, [guildId, loadDetail, handleError]);

  useEffect(() => {
    if (!channelId || messages[channelId]) return;
    const ch = detail?.channels.find((c) => c.id === channelId);
    if (!ch || ch.kind !== 1) return;
    api<Message[]>("GET", `/v1/channels/${channelId}/messages?limit=50`)
      .then((list) => Promise.all(list.reverse().map((m) => messageCrypto.decrypt(m))))
      .then((list) => setMessages((all) => ({ ...all, [channelId]: list })))
      .catch(handleError);
  }, [channelId, detail, messages, handleError]);

  useEffect(() => {
    if (audioRoot.current && !voiceRef.current)
      voiceRef.current = new Voice(audioRoot.current, () => bump((n) => n + 1));
    return () => {
      voiceRef.current?.leave();
    };
  }, []);

  const openLink = useCallback(
    (url: string) =>
      setModal(<LinkConfirm url={url} onClose={() => setModal(null)} />),
    [],
  );
  const showProfile = useCallback(
    (p: Person) =>
      setModal(<ProfileModal person={p} onClose={() => setModal(null)} />),
    [],
  );

  async function joinVoice(c: Channel) {
    try {
      await voiceRef.current?.join(c.id);
      setVoiceChannel(c.id);
      callNameRef.current = c.name;
      cheer("spin");
    } catch (e) {
      handleError(e);
    }
  }
  async function leaveVoice() {
    await voiceRef.current?.leave();
    setVoiceChannel(null);
  }
  const onlineRef = useRef(false);
  onlineRef.current = online;
  const diagnostics = useCallback(async (): Promise<DiagExtra> => {
    const v = voiceRef.current;
    const cfg = await ipc.config().catch(() => null);
    const st = v?.room ? await v.connectionStats().catch(() => null) : null;
    return {
      version: cfg?.version ?? "desconhecida",
      online: onlineRef.current,
      call: { inCall: !!v?.room, transport: st?.transport, rttMs: st?.rttMs, encrypted: v?.encrypted },
    };
  }, []);

  function openSettings(tab: SettingsTab = "perfil") {
    if (!me) return;
    setModal(
      <SettingsModal
        me={me}
        initialTab={tab}
        devices={<DevicesPanel voice={voiceRef.current} />}
        onSaved={(m) => {
          setMe(m);
          remember([m]);
        }}
        onClose={() => setModal(null)}
        onLoggedOut={onLoggedOut}
        diagnostics={diagnostics}
      />,
    );
  }
  async function logout() {
    await voiceRef.current?.leave();
    await ipc.logout().catch(() => {});
    onLoggedOut();
  }

  const channel = detail?.channels.find((c) => c.id === channelId) ?? null;
  const voice = voiceRef.current;
  const roomPeople = useRoomPeople(guildId, voiceChannel, people);
  const voiceName = detail?.channels.find((c) => c.id === voiceChannel)?.name ?? callNameRef.current;
  const mePerson: Person = me ?? {
    id: id.user_id,
    username: "…",
    avatar: null,
    accent: 0,
  };

  const mentionCount = Object.fromEntries(Object.entries(unread).map(([k, v]) => [k, v.n]));
  const newGuild = () =>
    setModal(
      <GuildModal
        canCreate={!!me?.can_create_guilds}
        onClose={() => setModal(null)}
        onDone={(gid) => {
          setModal(null);
          loadGuilds()
            .then(() => setGuildId(gid))
            .catch(handleError);
        }}
      />,
    );
  const inCall = !!(voiceChannel && voice?.room);
  const parts = inCall ? voice!.participants() : [];
  const cams = inCall ? voice!.cameras() : [];
  const screens = inCall ? voice!.screens() : [];
  const media = cams.length > 0 || screens.length > 0;
  const selected = parts.find((p) => p.identity === seat && !p.isMe);
  const myPart = parts.find((p) => p.isMe);
  const shaky = myPart && (myPart.quality === "poor" || myPart.quality === "lost" || (voice?.net.loss ?? 0) >= 5);
  const seatPanel = selected ? (
    <SeatPanel
      p={selected}
      person={personFor(selected.identity, selected.name, people)}
      voice={voice!}
      onProfile={showProfile}
      onClose={() => setSeat(null)}
    />
  ) : null;

  return (
    <div className="app">
      {/* ---------------------------------------------------------- top: the server sign and its rooms */}
      <header className="top" data-tauri-drag-region>
        <Mascot size={40} listen className="brand-mascot" />
        <GuildSwitcher
          guilds={guilds}
          current={detail ?? guilds.find((g) => g.id === guildId) ?? null}
          onPick={setGuildId}
          subtitle={
            members.length > 0
              ? `${members.length} ${members.length === 1 ? "pessoa" : "pessoas"} no servidor`
              : undefined
          }
          mentions={Object.values(unread).reduce<Record<string, number>>((acc, u) => {
            if (u.guild) acc[u.guild] = (acc[u.guild] ?? 0) + u.n;
            return acc;
          }, {})}
          canCreate={!!me?.can_create_guilds}
          onNew={newGuild}
          onInvite={
            detail && has(detail.permissions, P.CREATE_INVITE)
              ? () =>
                  api<{ code: string }>("POST", `/v1/guilds/${detail.id}/invites`, { max_uses: 10, ttl_hours: 24 })
                    .then((r) => setModal(<InviteModal code={r.code} onClose={() => setModal(null)} />))
                    .catch(handleError)
              : undefined
          }
        />
        <RoomStrip
          channels={detail?.channels ?? []}
          selected={channelId}
          mentions={mentionCount}
          voiceChannel={voiceChannel}
          roomPeople={roomPeople}
          callCount={parts.length}
          onText={(c) => setChannelId(c.id)}
          onVoice={joinVoice}
        />
        <div className="top-end">
          {!online && <span className="offline-chip">Reconectando…</span>}
          {me?.owner_needs_2fa && (
            <button
              className="pending-chip"
              title="Donos aprovam contas e criam servidores, então só a senha não basta."
              onClick={() => openSettings("sessoes")}
            >
              Ative a verificação em duas etapas
            </button>
          )}
          {pending.list.length > 0 && (
            <button
              className="pending-chip"
              onClick={() => setModal(<AccountsModal onChanged={pending.refresh} onClose={() => setModal(null)} />)}
            >
              {pending.list.length === 1 ? "1 conta esperando" : `${pending.list.length} contas esperando`}
            </button>
          )}
          <MeMenu person={mePerson} online={online} status={me?.status} onSettings={() => openSettings()} onLogout={logout} />
        </div>
      </header>

      {/* ---------------------------------------------------------- stage: the roda, or the rooms to join */}
      <main className={"stage-area" + (inCall ? " in-call" : "")}>
        {guilds.length === 0 ? (
          <div className="welcome">
            <Mascot size={150} className="wave" />
            <h2>Seu primeiro servidor</h2>
            <p>
              {me?.can_create_guilds
                ? "Crie um espaço para o seu grupo ou entre com o código de convite que alguém te mandou."
                : "Entre com o código de convite que alguém te mandou."}
            </p>
            <button className="btn primary" onClick={newGuild}>
              {me?.can_create_guilds ? "Criar ou entrar" : "Entrar com convite"}
            </button>
          </div>
        ) : inCall && voice ? (
          <section className={"call" + (media ? " media" : "")} aria-label="Sala de voz">
            <div className="call-head">
              <h2>{voiceName}</h2>
              <span className="live">ao vivo</span>
              <ConnectionInfo voice={voice} />
              {voice.safetyCode && <CallCode voice={voice} />}
              {voice.unverifiedPeers > 0 && (
                <p className="call-unverified" role="alert">
                  {voice.unverifiedPeers === 1 ? "1 pessoa na call não pôde ser verificada" : `${voice.unverifiedPeers} pessoas na call não puderam ser verificadas`}
                  {" "}e não ouve nem vê nada seu.
                </p>
              )}
            </div>
            {media && (
              <div className="call-media">
                {screens.length > 0 && <Screens voice={voice} tiles={screens} />}
                {cams.length > 0 && <Cameras tiles={cams} people={people} />}
              </div>
            )}
            <div className={"roda" + (media ? " compact" : "")} style={{ "--n": parts.length } as CSSProperties}>
              {!media && <div className="roda-ring" aria-hidden />}
              {!media && (
                <div className="roda-center">
                  {seatPanel ?? (
                    <>
                      <Mascot size={92} listen className="bob slow" />
                      <strong>{parts.length === 1 ? "Só você na roda" : `${parts.length} na roda`}</strong>
                      <small>
                        {parts.length === 1
                          ? "Chame a galera: quem entrar aparece aqui em volta."
                          : "Clique em alguém para ajustar o volume."}
                      </small>
                    </>
                  )}
                </div>
              )}
              {parts.map((p, i) => {
                const person = personFor(p.identity, p.name, people);
                const state = p.speaking
                  ? "falando"
                  : p.muted
                    ? "mic desligado"
                    : p.sharing
                      ? "mostrando a tela"
                      : p.camera
                        ? "com câmera"
                        : "ouvindo";
                return (
                  <div
                    key={p.identity}
                    className={"seat" + (p.speaking ? " speaking" : "") + (seat === p.identity ? " selected" : "")}
                    style={{ "--a": `${(i / Math.max(parts.length, 1)) * 360 - 90}deg`, "--accent": accent(person.accent) } as CSSProperties}
                  >
                    <button
                      onClick={() => (p.isMe ? showProfile(person) : setSeat(seat === p.identity ? null : p.identity))}
                      aria-label={p.isMe ? "Seu perfil" : `Volume e opções de ${person.username}`}
                      aria-expanded={p.isMe ? undefined : seat === p.identity}
                    >
                      <Avatar person={person} size={media ? 52 : parts.length > 8 ? 64 : 84} />
                    </button>
                    <span className="seat-name">
                      {person.username}
                      {p.isMe && <small> (você)</small>}
                    </span>
                    <span className="seat-flags">
                      <QualityDot q={p.quality} net={p.isMe ? voice.net : undefined} />
                      {p.silenced && <SpeakerOffIcon size={13} />}
                      {p.muted && <MicOffIcon size={13} />}
                      {p.sharing && <ScreenIcon size={13} />}
                      {p.camera && <CameraIcon size={13} />}
                      {!media && <span className="seat-state">{p.silenced ? "silenciado por você" : state}</span>}
                    </span>
                  </div>
                );
              })}
            </div>
            {media && seatPanel && <div className="seat-float">{seatPanel}</div>}
            <div className="call-notes">
              {shaky && (
                <p className="net-warn" role="status">
                  Sua internet está instável
                  {voice.net.loss ? ` (perdendo ${String(voice.net.loss).replace(".", ",")}% do som)` : ""}: sua voz pode
                  picotar para os outros. No Wi-Fi, ficar perto do roteador ou usar cabo costuma resolver.
                </p>
              )}
              {voice.sharing && <ScreenLive voice={voice} />}
              {!voice.sharing && voice.screenNote && <p className="screen-note">{voice.screenNote}</p>}
              {voice.deviceNote && <p className="screen-note">{voice.deviceNote}</p>}
            </div>
            <div className="dock">
              {screenMenu && !voice.sharing && (
                <div className="screen-modes" role="menu" aria-label="Qualidade do compartilhamento">
                  {(Object.keys(SCREEN_MODES) as ScreenMode[]).map((m) => (
                    <button
                      key={m}
                      role="menuitem"
                      onClick={() => {
                        setScreenMenu(false);
                        voice.startScreen(m).catch(handleError);
                      }}
                    >
                      <strong>{SCREEN_MODES[m].label}</strong>
                      <span>{SCREEN_MODES[m].detail}</span>
                    </button>
                  ))}
                </div>
              )}
              <button
                className={"round" + (voice.micOn ? "" : " off")}
                onClick={() => voice.toggleMic().catch(handleError)}
                disabled={!voice.canSpeak}
                aria-label={voice.micOn ? "Silenciar microfone" : "Ativar microfone"}
                title={voice.micOn ? "Silenciar microfone" : "Ativar microfone"}
              >
                {voice.micOn ? <MicIcon /> : <MicOffIcon />}
              </button>
              <button
                className={"round" + (voice.cameraOn ? " live" : "")}
                onClick={() => voice.toggleCamera().catch(handleError)}
                disabled={!voice.canStream}
                aria-label={voice.cameraOn ? "Desligar a câmera" : "Ligar a câmera"}
                title={voice.cameraOn ? "Desligar a câmera" : "Ligar a câmera"}
              >
                {voice.cameraOn ? <CameraIcon /> : <CameraOffIcon />}
              </button>
              <button
                className={"round" + (voice.sharing ? " live" : screenMenu ? " open" : "")}
                onClick={() => (voice.sharing ? voice.stopScreen().catch(handleError) : setScreenMenu(!screenMenu))}
                disabled={!voice.canStream || (!voice.sharing && screens.length > 0)}
                title={
                  !voice.sharing && screens.length > 0
                    ? "Alguém já está compartilhando. Só uma tela por vez em cada call."
                    : voice.sharing
                      ? "Parar de compartilhar a tela"
                      : "Compartilhar a tela"
                }
                aria-expanded={screenMenu}
                aria-label={voice.sharing ? "Parar de compartilhar a tela" : "Compartilhar a tela"}
              >
                <ScreenIcon />
              </button>
              <button
                className="round"
                onClick={() => openSettings("audio")}
                aria-label="Microfone, som e câmera"
                title="Microfone, som e câmera"
              >
                <GearIcon />
              </button>
              <button className="leave-btn" onClick={leaveVoice}>
                <LeaveIcon size={18} /> Sair da roda
              </button>
            </div>
          </section>
        ) : voice?.dropped && voiceChannel ? (
          <section className="dropped-card">
            <Mascot size={88} />
            <h2>{voice.dropped}</h2>
            <p>{voice.rejoining ? "Reconectando sozinho…" : "Entre de novo para voltar a falar com a galera."}</p>
            <div className="row">
              <button
                className="btn primary"
                onClick={() => {
                  const c = detail?.channels.find((x) => x.id === voiceChannel);
                  if (c) void joinVoice(c);
                }}
              >
                Entrar de novo
              </button>
              <button className="btn quiet" onClick={() => void leaveVoice()}>
                Agora não
              </button>
            </div>
          </section>
        ) : (
          <Lobby
            channels={detail?.channels ?? []}
            roomPeople={roomPeople}
            members={members}
            people={people}
            onVoice={joinVoice}
            onProfile={showProfile}
          />
        )}
      </main>

      {/* ---------------------------------------------------------- the conversation, beside the stage */}
      <aside className="talk">
        <IdentityChangedBanner names={Object.fromEntries(Object.values(people).map((p) => [p.id, p.username]))} />
        {channel?.kind === 1 ? (
          <ChatView
            key={channel.id}
            channel={channel}
            messages={messages[channel.id] ?? null}
            meId={id.user_id}
            people={people}
            onLink={openLink}
            onProfile={showProfile}
            onError={handleError}
          />
        ) : (
          <div className="talk-empty">
            <HashIcon size={28} />
            <p>
              {guilds.length === 0
                ? "As conversas do servidor aparecem aqui."
                : "Escolha uma conversa lá em cima para ver as mensagens."}
            </p>
          </div>
        )}
      </aside>

      <div ref={audioRoot} className="hidden-audio" aria-hidden />
      {modal}
      {approval && <ApprovalPrompt request={approval} onClose={() => setApproval(null)} />}
    </div>
  );
}

function personFor(
  identity: string,
  name: string,
  people: Record<string, Person>,
): Person {
  const uid = identity.split(".")[0];
  return people[uid] ?? { id: uid, username: name, avatar: null, accent: 0 };
}

function initials(name: string) {
  return name
    .split(/\s+/)
    .slice(0, 2)
    .map((w) => w[0]?.toUpperCase() ?? "")
    .join("");
}

// ---------------------------------------------------------------- channels

function GuildSwitcher(props: {
  guilds: Guild[];
  current: Guild | null;
  onPick: (id: string) => void;
  /** Unseen mentions per server. */
  mentions: Record<string, number>;
  subtitle?: string;
  onNew: () => void;
  canCreate: boolean;
  onInvite?: () => void;
}) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) =>
      !box.current?.contains(e.target as Node) && setOpen(false);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", esc);
    return () => {
      window.removeEventListener("mousedown", close);
      window.removeEventListener("keydown", esc);
    };
  }, [open]);
  const others = props.guilds.length - (props.current ? 1 : 0);
  const elsewhere = Object.entries(props.mentions).reduce((n, [g, c]) => (g === props.current?.id ? n : n + c), 0);
  return (
    <div className="switcher">
      <div className="switcher-anchor" ref={box}>
        <button
          className={"switcher-btn" + (open ? " open" : "")}
          aria-haspopup="listbox"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          <span className="tile">
            {props.current ? initials(props.current.name) : "+"}
            {elsewhere > 0 && (
              <span className="badge on-tile" aria-label={`${elsewhere} menções em outros servidores`}>
                {elsewhere > 99 ? "99+" : elsewhere}
              </span>
            )}
          </span>
          <span className="switcher-text">
            <strong>{props.current?.name ?? "Nenhum servidor"}</strong>
            <small>
              {props.subtitle ??
                (others > 0
                  ? `${others} outro${others > 1 ? "s" : ""} servidor${others > 1 ? "es" : ""}`
                  : "Trocar ou criar servidor")}
            </small>
          </span>
          <svg
            className="chev"
            width="16"
            height="16"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.2"
            strokeLinecap="round"
            aria-hidden
          >
            <path d="m6 9 6 6 6-6" />
          </svg>
        </button>
        {open && (
          <div
            className="switcher-menu"
            role="listbox"
            aria-label="Seus servidores"
          >
            {props.guilds.map((g) => (
              <button
                key={g.id}
                role="option"
                aria-selected={g.id === props.current?.id}
                className={g.id === props.current?.id ? "on" : ""}
                onClick={() => {
                  props.onPick(g.id);
                  setOpen(false);
                }}
              >
                <span className="tile">{initials(g.name)}</span>
                <span>{g.name}</span>
                {(props.mentions[g.id] ?? 0) > 0 && (
                  <span className="badge" aria-label={`${props.mentions[g.id]} menções`}>
                    {props.mentions[g.id]}
                  </span>
                )}
              </button>
            ))}
            {props.onInvite && (
              <button
                className="switcher-new"
                onClick={() => {
                  setOpen(false);
                  props.onInvite!();
                }}
              >
                <span className="tile">
                  <PlusIcon size={16} />
                </span>
                <span>Chamar alguém para {props.current?.name ?? "este servidor"}</span>
              </button>
            )}
            <button
              className="switcher-new"
              onClick={() => {
                setOpen(false);
                props.onNew();
              }}
            >
              <span className="tile">
                <PlusIcon size={16} />
              </span>
              <span>{props.canCreate ? "Criar ou entrar em um servidor" : "Entrar com convite"}</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

/** Voice rooms first, as cards; text conversations below as a compact list. */
type VoiceState = { user_id: string; name: string; sharing: boolean; camera: boolean };
type RoomPerson = Person & { sharing: boolean };
const ROOMS_EVERY_MS = 10_000;

/**
 * Who is in each voice room of this server, for people outside the call too.
 * Asked every 10 s while the window is visible (the server caches it, so this
 * costs almost nothing), and right after we join or leave.
 */
function useRoomPeople(guildId: string | null, voiceChannel: string | null, people: Record<string, Person>) {
  const [states, setStates] = useState<Record<string, VoiceState[]>>({});
  useEffect(() => {
    if (!guildId) return;
    let alive = true;
    const load = () => {
      if (document.visibilityState !== "visible") return;
      api<Record<string, VoiceState[]>>("GET", `/v1/guilds/${guildId}/voice-states`)
        .then((s) => alive && setStates(s ?? {}))
        .catch(() => {});
    };
    setStates({});
    load();
    const again = window.setTimeout(load, 6000); // after a join/leave, past the server's cache
    const every = window.setInterval(load, ROOMS_EVERY_MS);
    document.addEventListener("visibilitychange", load);
    return () => {
      alive = false;
      window.clearTimeout(again);
      window.clearInterval(every);
      document.removeEventListener("visibilitychange", load);
    };
  }, [guildId, voiceChannel]);
  const out: Record<string, RoomPerson[]> = {};
  for (const [room, list] of Object.entries(states)) {
    out[room] = (list ?? []).map((v) => ({ ...personFor(v.user_id, v.name, people), sharing: v.sharing }));
  }
  return out;
}

/** The server's rooms as one strip across the top: voice rooms first, then conversations. */
function RoomStrip(props: {
  channels: Channel[];
  selected: string | null;
  mentions: Record<string, number>;
  voiceChannel: string | null;
  roomPeople: Record<string, RoomPerson[]>;
  callCount: number;
  onText: (c: Channel) => void;
  onVoice: (c: Channel) => void;
}) {
  const voice = props.channels.filter((c) => c.kind === 2);
  const text = props.channels.filter((c) => c.kind === 1);
  if (voice.length + text.length === 0) return <div className="strip" />;
  return (
    <nav className="strip" aria-label="Salas e conversas">
      {voice.map((c) => {
        const here = c.id === props.voiceChannel;
        const can = has(c.permissions, P.CONNECT);
        const n = here ? props.callCount : (props.roomPeople[c.id]?.length ?? 0);
        return (
          <button
            key={c.id}
            className={"pill voice" + (here ? " here" : "")}
            onClick={() => !here && props.onVoice(c)}
            disabled={!can}
            aria-pressed={here}
            title={here ? "Você está nesta roda" : can ? `Entrar na roda ${c.name}` : "Sem permissão para entrar"}
          >
            {n > 0 ? <i className="pill-live" aria-hidden /> : <SpeakerIcon size={14} />}
            <span>{c.name}</span>
            {n > 0 && <small>{n}</small>}
          </button>
        );
      })}
      {voice.length > 0 && text.length > 0 && <span className="strip-sep" aria-hidden />}
      {text.map((c) => (
        <button
          key={c.id}
          className={"pill text" + (c.id === props.selected ? " on" : "")}
          onClick={() => props.onText(c)}
          aria-current={c.id === props.selected ? "page" : undefined}
        >
          <HashIcon size={13} />
          <span>{c.name}</span>
          {channelLevel(c.id) === "none" && <BellOffIcon size={12} />}
          {(props.mentions[c.id] ?? 0) > 0 && (
            <span className="badge" aria-label={`${props.mentions[c.id]} menções`}>
              {props.mentions[c.id]}
            </span>
          )}
        </button>
      ))}
    </nav>
  );
}

/** Small circle of faces: who is sitting in a room right now. */
function MiniRoda({ people }: { people: Person[] }) {
  const shown = people.slice(0, 8);
  return (
    <div className="mini-roda" aria-hidden>
      <span className="mini-ring" />
      {shown.map((p, i) => (
        <span key={p.id} className="mini-seat" style={{ "--a": `${(i / shown.length) * 360 - 90}deg` } as CSSProperties}>
          <Avatar person={p} size={30} />
        </span>
      ))}
      <span className="mini-count">{people.length > 0 ? people.length : ""}</span>
    </div>
  );
}

/** Not in a call: the rooms to join, and who is in the server. */
function Lobby(props: {
  channels: Channel[];
  roomPeople: Record<string, RoomPerson[]>;
  members: Member[];
  people: Record<string, Person>;
  onVoice: (c: Channel) => void;
  onProfile: (p: Person) => void;
}) {
  const rooms = props.channels.filter((c) => c.kind === 2);
  const busy = rooms.reduce((n, c) => n + (props.roomPeople[c.id]?.length ?? 0), 0);
  return (
    <section className="lobby">
      <header className="lobby-head">
        <h2>{busy > 0 ? "Tem gente na roda" : "Tudo quieto por aqui"}</h2>
        <p>
          {busy > 0
            ? "Entre numa sala para falar com quem já está lá."
            : "Entre numa sala: quem chegar depois aparece em volta de você."}
        </p>
      </header>
      {rooms.length > 0 ? (
        <ul className="lobby-rooms">
          {rooms.map((c) => {
            const inside = props.roomPeople[c.id] ?? [];
            const can = has(c.permissions, P.CONNECT);
            return (
              <li key={c.id} className={"room-card" + (inside.length > 0 ? " busy" : "")}>
                <MiniRoda people={inside} />
                <div className="room-card-text">
                  <strong>{c.name}</strong>
                  <small>
                    {inside.length === 0
                      ? "Ninguém ainda"
                      : inside.length === 1
                        ? `${inside[0].username} está aqui`
                        : `${inside.length} pessoas`}
                    {inside.some((p) => p.sharing) && " · tela ao vivo"}
                  </small>
                </div>
                <button className="btn primary small" onClick={() => props.onVoice(c)} disabled={!can}>
                  {can ? "Entrar na roda" : "Sem permissão"}
                </button>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="lobby-none">Este servidor ainda não tem salas de voz.</p>
      )}
      {props.members.length > 0 && (
        <section className="lobby-people" aria-label="Pessoas no servidor">
          <h3>
            Pessoas no servidor <span>{props.members.length}</span>
          </h3>
          <ul>
            {props.members.map((m) => {
              const p = props.people[m.id] ?? m;
              const status = props.people[m.id]?.status ?? m.status;
              return (
                <li key={m.id}>
                  <button onClick={() => props.onProfile(p)} title={status || undefined}>
                    <Avatar person={p} size={28} />
                    <span style={{ color: accent(p.accent) }}>{m.username}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </section>
  );
}

/** Your avatar, top right: profile, settings, updates, leaving. */
function MeMenu(props: { person: Person; online: boolean; status?: string | null; onSettings: () => void; onLogout: () => void }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", esc);
    return () => {
      window.removeEventListener("mousedown", close);
      window.removeEventListener("keydown", esc);
    };
  }, [open]);
  return (
    <div className="me-menu" ref={box}>
      <button
        className="me-chip"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label="Seu perfil e configurações"
        title="Seu perfil e configurações"
        onClick={() => setOpen(!open)}
      >
        <Avatar person={props.person} size={38} />
        <span className={"presence " + (props.online ? "on" : "off")} />
      </button>
      {open && (
        <div className="me-pop" role="menu">
          <div className="me-pop-head">
            <Avatar person={props.person} size={44} />
            <span>
              <strong>{props.person.username}</strong>
              <small>{props.online ? props.status || "Conectado" : "Reconectando…"}</small>
            </span>
          </div>
          <button
            role="menuitem"
            onClick={() => {
              setOpen(false);
              props.onSettings();
            }}
          >
            <GearIcon size={16} /> Perfil e configurações
          </button>
          <div className="me-pop-update">
            <UpdateButton />
          </div>
          <button role="menuitem" className="me-pop-out" onClick={props.onLogout}>
            <LeaveIcon size={16} /> Sair da conta
          </button>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- chat

type Group = {
  author: Person;
  mine: boolean;
  first: Message;
  items: Message[];
};

function groupMessages(
  list: Message[],
  meId: string,
  people: Record<string, Person>,
): Group[] {
  const out: Group[] = [];
  for (const m of list) {
    const last = out[out.length - 1];
    const prev = last?.items[last.items.length - 1];
    if (
      last &&
      prev &&
      prev.author_id === m.author_id &&
      Date.parse(m.created_at) - Date.parse(prev.created_at) < 5 * 60_000
    ) {
      last.items.push(m);
      continue;
    }
    const author = people[m.author_id] ?? {
      id: m.author_id,
      username: m.author_name,
      avatar: m.author_avatar,
      accent: m.author_accent,
    };
    out.push({ author, mine: m.author_id === meId, first: m, items: [m] });
  }
  return out;
}

function dayLabel(iso: string) {
  const d = new Date(iso);
  const today = new Date();
  const y = new Date(Date.now() - 86_400_000);
  if (d.toDateString() === today.toDateString()) return "Hoje";
  if (d.toDateString() === y.toDateString()) return "Ontem";
  return d.toLocaleDateString("pt-BR", { day: "numeric", month: "long" });
}

function ChatView(props: {
  channel: Channel;
  messages: Message[] | null;
  meId: string;
  people: Record<string, Person>;
  onLink: (url: string) => void;
  onProfile: (p: Person) => void;
  onError: (e: unknown) => void;
}) {
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [viewing, setViewing] = useState<{ item: Attachment; url: string } | null>(null);
  const [deleting, setDeleting] = useState<Message | null>(null);
  const removeMessage = (m: Message) =>
    api("DELETE", `/v1/channels/${props.channel.id}/messages/${m.id}`).catch(props.onError);
  const bottom = useRef<HTMLDivElement>(null);
  const picker = useRef<HTMLInputElement>(null);
  const uploads = usePendingUploads(props.channel.id);
  const canSend = has(props.channel.permissions, P.SEND_MESSAGES);
  const canAttach = canSend && has(props.channel.permissions, P.ATTACH_FILES);
  const canManage = has(props.channel.permissions, P.MANAGE_MESSAGES);

  useEffect(() => {
    bottom.current?.scrollIntoView({ block: "end" });
  }, [props.messages?.length]);

  const groups = useMemo(
    () => groupMessages(props.messages ?? [], props.meId, props.people),
    [props.messages, props.meId, props.people],
  );
  const nameOf = (uid: string) => props.people[uid]?.username ?? "alguém";
  const opts = {
    onLink: props.onLink,
    mentionName: nameOf,
    selfId: props.meId,
  };

  async function send(e?: FormEvent) {
    e?.preventDefault();
    const content = cleanText(draft).trim();
    if ((!content && uploads.ids.length === 0) || sending || uploads.busy || uploads.failed) return;
    if ([...content].length > 4000) {
      props.onError(new Error("A mensagem passa de 4000 caracteres."));
      return;
    }
    setSending(true);
    try {
      // Encrypted here for everyone who can read the channel; the server gets
      // only ciphertext, plus whom to notify. If the readers changed meanwhile,
      // the server asks for a new channel key: encrypt again once.
      const { mentions, everyone } = mentionsOf(content);
      for (let attempt = 0; ; attempt++) {
        const sealed = await messageCrypto.encrypt(props.channel.id, content, uploads.metas);
        try {
          await api("POST", `/v1/channels/${props.channel.id}/messages`, {
            ...sealed,
            mentions,
            mention_everyone: everyone,
            nonce: crypto.randomUUID(),
            attachments: uploads.ids,
          });
          break;
        } catch (err) {
          if (attempt < 2 && err instanceof ApiError && err.status === 409) {
            messageCrypto.invalidate(props.channel.id);
            continue;
          }
          throw err;
        }
      }
      setDraft("");
      uploads.clear();
      cheer("hop");
    } catch (err) {
      // The banner above the chat already explains this one; the draft stays.
      if (err instanceof IdentityChanged) return;
      props.onError(err);
    } finally {
      setSending(false);
    }
  }

  let lastDay = "";
  return (
    <section
      className={"chat" + (dragging ? " dragging" : "")}
      onDragOver={(e) => {
        if (!canAttach || !e.dataTransfer.types.includes("Files")) return;
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragging(false);
      }}
      onDrop={(e) => {
        setDragging(false);
        if (!canAttach || e.dataTransfer.files.length === 0) return;
        e.preventDefault();
        uploads.add(Array.from(e.dataTransfer.files));
      }}
    >
      {viewing && <Lightbox item={viewing.item} url={viewing.url} onClose={() => setViewing(null)} />}
      {deleting && (
        <Modal title="Apagar mensagem?" onClose={() => setDeleting(null)}>
          <p>Ela some para todo mundo e não dá para desfazer.</p>
          <blockquote className="delete-preview">
            {deleting.content
              ? deleting.content.length > 300
                ? deleting.content.slice(0, 300) + "…"
                : deleting.content
              : `${deleting.attachments?.length ?? 0} arquivo(s)`}
          </blockquote>
          <p className="hint">Dica: segure Shift ao clicar na lixeira para apagar sem esta pergunta.</p>
          <div className="row end">
            <button className="btn quiet" autoFocus onClick={() => setDeleting(null)}>
              Cancelar
            </button>
            <button
              className="btn danger"
              onClick={() => {
                void removeMessage(deleting);
                setDeleting(null);
              }}
            >
              Apagar
            </button>
          </div>
        </Modal>
      )}
      <header className="chat-head">
        <HashIcon size={20} />
        <h1>{props.channel.name}</h1>
        <ChannelLock channelId={props.channel.id} refresh={props.messages?.length ?? 0} />
        <NotifyBell channelId={props.channel.id} />
      </header>
      <div className="stream">
        {props.messages === null && (
          <p className="stream-note">Carregando a conversa…</p>
        )}
        {props.messages?.length === 0 && (
          <div className="stream-start">
            <Mascot size={84} className="wave" />
            <h2>Começo de #{props.channel.name}</h2>
            <p>
              Diga oi. Tudo o que for escrito aqui fica só entre quem tem acesso
              a este canal.
            </p>
          </div>
        )}
        {groups.map((g) => {
          const day = dayLabel(g.first.created_at);
          const divider = day !== lastDay;
          lastDay = day;
          return (
            <Fragment key={g.first.id}>
              {divider && <div className="day">{day}</div>}
              <div
                className={"group" + (g.mine ? " mine" : "")}
                style={{ "--accent": accent(g.author.accent) } as CSSProperties}
              >
                {!g.mine && (
                  <button
                    className="group-avatar"
                    onClick={() => props.onProfile(g.author)}
                    aria-label={`Perfil de ${g.author.username}`}
                  >
                    <Avatar person={g.author} size={36} />
                  </button>
                )}
                <div className="group-body">
                  <div className="group-head">
                    {!g.mine && (
                      <button
                        className="author"
                        onClick={() => props.onProfile(g.author)}
                      >
                        {g.author.username}
                        <VerifiedMark userId={g.author.id} />
                      </button>
                    )}
                    <time>
                      {new Date(g.first.created_at).toLocaleTimeString(
                        "pt-BR",
                        { hour: "2-digit", minute: "2-digit" },
                      )}
                    </time>
                  </div>
                  {g.items.map((m) => {
                    const mentioned =
                      !g.mine &&
                      (m.mention_everyone || (m.mentions ?? []).includes(props.meId));
                    return (
                      <div
                        key={m.id}
                        className={
                          "bubble-row" + (mentioned ? " mentioned" : "")
                        }
                      >
                        <div className={"bubble" + (m.content || m.locked ? "" : " bare") + (m.locked ? " locked" : "")}>
                          {m.locked && (
                            <span className="locked-note">
                              <LockIcon />{" "}
                              {m.locked === "before"
                                ? "Mensagem de antes de este aparelho entrar no canal. Ela é criptografada e não pode ser aberta aqui."
                                : m.locked === "copy"
                                  ? "Cópia de uma mensagem antiga enviada de novo pelo servidor. Ela foi escondida."
                                  : "Não foi possível abrir esta mensagem: ela não está assinada por um aparelho da pessoa."}
                            </span>
                          )}
                          {m.trust === "changed" && (
                            <span className="trust-note" title="Assinada por uma identidade diferente da que este PC conhecia para essa pessoa.">
                              identidade diferente
                            </span>
                          )}
                          {m.content && renderMarkdown(m.content, opts)}
                          {m.edited_at && (
                            <span className="edited"> editado</span>
                          )}
                          <AttachmentList items={m.attachments ?? []} onImage={(item, url) => setViewing({ item, url })} />
                        </div>
                        {(g.mine || canManage) && (
                          <button
                            className="bubble-action"
                            title="Apagar mensagem"
                            aria-label="Apagar mensagem"
                            onClick={(e) =>
                              e.shiftKey ? void removeMessage(m) : setDeleting(m)
                            }
                          >
                            <TrashIcon size={15} />
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            </Fragment>
          );
        })}
        <div ref={bottom} />
      </div>
      <PendingTray items={uploads.items} onRemove={uploads.remove} />
      <form className="composer" onSubmit={send}>
        {canAttach && (
          <>
            <button
              type="button"
              className="attach"
              onClick={() => picker.current?.click()}
              aria-label="Anexar arquivos"
              title="Anexar arquivos (ou cole uma imagem / arraste para cá)"
            >
              <ClipIcon size={20} />
            </button>
            <input
              ref={picker}
              type="file"
              multiple
              hidden
              onChange={(e) => {
                uploads.add(Array.from(e.target.files ?? []));
                e.target.value = "";
              }}
            />
          </>
        )}
        <textarea
          value={draft}
          maxLength={4000}
          disabled={!canSend}
          placeholder={
            canSend
              ? `Escreva em #${props.channel.name}`
              : "Você não pode enviar mensagens neste canal"
          }
          onChange={(e) => setDraft(e.target.value)}
          onPaste={(e) => {
            const pasted = Array.from(e.clipboardData.files);
            if (pasted.length > 0 && canAttach) {
              e.preventDefault();
              uploads.add(pasted);
            }
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void send();
            }
          }}
          rows={1}
        />
        <button
          className="send"
          disabled={!canSend || (!draft.trim() && uploads.ids.length === 0) || sending || uploads.busy || uploads.failed}
          title={uploads.busy ? "Esperando os arquivos terminarem de subir" : uploads.failed ? "Tire os arquivos com erro para enviar" : undefined}
          aria-label="Enviar mensagem"
        >
          <SendIcon size={20} />
        </button>
      </form>
    </section>
  );
}

// ---------------------------------------------------------------- screens

/** Shows what is really being sent, refreshed every 2 s while sharing. */
function ScreenLive({ voice }: { voice: Voice }) {
  const [, tick] = useState(0);
  useEffect(() => {
    const t = window.setInterval(() => tick((n) => n + 1), 2000);
    return () => window.clearInterval(t);
  }, []);
  const st = voice.screenStats();
  const mode = voice.screenMode ? SCREEN_MODES[voice.screenMode].label : "";
  return (
    <div className="screen-live">
      <p>
        <strong>{mode}</strong>
        {st
          ? ` ${st.width}×${st.height} a ${st.fps} fps${st.codec ? ` em ${st.codec}` : ""}`
          : " iniciando…"}
      </p>
      {voice.screenSoftware && (
        <p>
          Este PC não tem aceleração de vídeo para transmitir, então a
          qualidade foi ajustada para a call não travar.
        </p>
      )}
      <p className="warn">
        Sua tela está ao vivo. Notificações e janelas visíveis aparecem para
        todos.
      </p>
    </div>
  );
}

/** Checks for a new version only when asked; offers to install it if there is one. */
function UpdateButton() {
  const [state, setState] = useState<
    { s: "idle" } | { s: "checking" } | { s: "latest" } | { s: "found"; version: string } | { s: "installing"; version: string } | { s: "error"; msg: string }
  >({ s: "idle" });
  useEffect(() => {
    if (state.s !== "latest") return;
    const t = window.setTimeout(() => setState({ s: "idle" }), 6000);
    return () => window.clearTimeout(t);
  }, [state.s]);

  async function check() {
    setState({ s: "checking" });
    try {
      const u = await ipc.checkUpdate();
      setState(u ? { s: "found", version: u.version } : { s: "latest" });
    } catch (e) {
      console.error("update check", e);
      const detail = String((e as Error)?.message ?? e).slice(0, 200);
      setState({ s: "error", msg: `Não consegui checar agora. Detalhe: ${detail}` });
    }
  }
  async function install(version: string) {
    setState({ s: "installing", version });
    try {
      await ipc.installUpdate();
    } catch (e) {
      setState({ s: "error", msg: String((e as Error)?.message ?? e) });
    }
  }

  if (state.s === "found" || state.s === "installing") {
    const busy = state.s === "installing";
    return (
      <div className="update" role="status">
        <p>
          <strong>Versão nova do Osted</strong>
          <span>{busy ? "Baixando e instalando… o app reabre sozinho." : `A ${state.version} está pronta para instalar.`}</span>
        </p>
        <button className="btn primary small" disabled={busy} onClick={() => void install(state.version)}>
          {busy ? "Atualizando…" : "Atualizar"}
        </button>
      </div>
    );
  }
  return (
    <div className="update-check">
      <button className="btn quiet small" disabled={state.s === "checking"} onClick={() => void check()}>
        {state.s === "checking" ? "Checando…" : "Checar atualizações"}
      </button>
      {state.s === "latest" && <span className="hint">Você já está na versão mais nova.</span>}
      {state.s === "error" && <span className="update-error">{state.msg}</span>}
    </div>
  );
}

/** Ping to the voice server, refreshed every few seconds; warns when it is high. */
const LEVELS: { level: Level; label: string; hint: string }[] = [
  { level: "all", label: "Todas as mensagens", hint: "Avisa a cada mensagem nova" },
  { level: "mentions", label: "Só quando me marcarem", hint: "Seu @nome, @everyone ou @here" },
  { level: "none", label: "Silenciar canal", hint: "Nenhum aviso deste canal" },
];

/** Which messages in this channel get a notification, only on this PC. */
function NotifyBell({ channelId }: { channelId: string }) {
  const [open, setOpen] = useState(false);
  const [level, setLevel] = useState(() => channelLevel(channelId));
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => onNotifyPrefs(() => setLevel(channelLevel(channelId))), [channelId]);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", esc);
    return () => {
      window.removeEventListener("mousedown", close);
      window.removeEventListener("keydown", esc);
    };
  }, [open]);
  const current = LEVELS.find((l) => l.level === level)!;
  return (
    <div className="bell" ref={box}>
      <button
        className={"bell-btn" + (level === "none" ? " off" : "")}
        onClick={() => setOpen(!open)}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`Notificações deste canal: ${current.label}`}
        title={`Notificações: ${current.label}`}
      >
        {level === "none" ? <BellOffIcon size={17} /> : <BellIcon size={17} />}
      </button>
      {open && (
        <div className="bell-menu" role="menu" aria-label="Notificações deste canal">
          {LEVELS.map((l) => (
            <button
              key={l.level}
              role="menuitemradio"
              aria-checked={l.level === level}
              className={l.level === level ? "on" : ""}
              onClick={() => {
                setChannelLevel(channelId, l.level);
                setOpen(false);
              }}
            >
              <strong>{l.label}</strong>
              <small>{l.hint}</small>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Messages here are end-to-end encrypted; the code lets people check nobody is in the middle. */
function ChannelLock({ channelId, refresh }: { channelId: string; refresh: number }) {
  const [info, setInfo] = useState<{ code: string; devices: number } | null>(null);
  useEffect(() => {
    let alive = true;
    messageCrypto
      .safetyCode(channelId)
      .then((i) => alive && setInfo(i))
      .catch(() => alive && setInfo(null));
    return () => {
      alive = false;
    };
  }, [channelId, refresh]);
  if (!info) return null;
  return (
    <p
      className="e2ee chat-lock"
      title={`Só quem está neste canal consegue ler: nem o servidor tem a chave. ${info.devices} aparelho(s) podem ler agora. Para ter certeza de que ninguém está no meio, confiram se o código é igual na tela de todo mundo.`}
    >
      <LockIcon /> <span className="lock-word">Criptografado · </span><strong>{info.code}</strong>
    </p>
  );
}

/**
 * The call's safety code. When everyone reads it out loud and it matches, one
 * click marks the people in the call as verified (see e2ee.ts).
 */
function CallCode({ voice }: { voice: Voice }) {
  usePins();
  const code = voice.safetyCode;
  const people = voice.codePeople;
  const allVerified = people.length > 0 && people.every((p) => pins.verified(p.uid));
  return (
    <div className="call-code-box">
      <p
        className="e2ee call-code"
        title="Só quem está na call consegue ouvir e ver: nem o servidor tem a chave. Para ter certeza de que ninguém está no meio, leiam o código em voz alta e confiram se é igual na tela de todo mundo."
      >
        <LockIcon /> <strong>{code}</strong>
      </p>
      {people.length > 0 &&
        (allVerified ? (
          <span className="call-verified">
            <VerifiedIcon size={14} /> todos verificados
          </span>
        ) : (
          <button
            className="btn quiet small"
            title="Use depois de todo mundo ler o código em voz alta e ele ser igual em todas as telas."
            onClick={() => voice.confirmCode(code)}
          >
            O código é igual para todos
          </button>
        ))}
    </div>
  );
}

function ConnectionInfo({ voice }: { voice: Voice }) {
  const [st, setSt] = useState<{ rttMs: number; transport: string } | null>(null);
  useEffect(() => {
    let alive = true;
    const read = () => void voice.connectionStats().then((s) => alive && setSt(s));
    read();
    const t = window.setInterval(read, 4000);
    return () => {
      alive = false;
      window.clearInterval(t);
    };
  }, [voice]);
  if (!st) return null;
  const relay = st.transport.startsWith("TURN");
  const tcp = st.transport !== "UDP" && !relay;
  const level = st.rttMs > 250 || tcp ? "bad" : st.rttMs > 120 || relay ? "meh" : "good";
  return (
    <p className={"conn " + level} title={`Conexão com o servidor de voz por ${st.transport}`}>
      <span aria-hidden />
      {st.rttMs} ms
      {relay
        ? " · sua rede bloqueia chamadas, então a voz está indo pelo caminho de sites (um pouco mais de atraso)"
        : tcp
        ? " · conexão por TCP: dá para falar, mas com mais atraso"
        : level === "bad"
          ? " · internet lenta agora"
          : ""}
    </p>
  );
}

function Cameras({ tiles, people }: { tiles: CameraTile[]; people: Record<string, Person> }) {
  const [big, setBig] = useState<string | null>(null);
  const focused = big !== null && tiles.length > 1 && tiles.some((t) => t.key === big);
  // The enlarged camera goes first, with the others in a column beside it.
  const ordered = focused ? [...tiles].sort((a, b) => (a.key === big ? -1 : b.key === big ? 1 : 0)) : tiles;
  return (
    <div className={"cams" + (focused ? " focus" : "")}>
      {ordered.map((t) => {
        const person = personFor(t.identity, t.name, people);
        return (
          <CameraVideo
            key={t.key}
            tile={t}
            name={person.username}
            color={accent(person.accent)}
            big={big === t.key}
            onToggle={() => setBig(big === t.key ? null : t.key)}
          />
        );
      })}
    </div>
  );
}

function CameraVideo({
  tile,
  name,
  color,
  big,
  onToggle,
}: {
  tile: CameraTile;
  name: string;
  color: string;
  big: boolean;
  onToggle: () => void;
}) {
  const ref = useRef<HTMLVideoElement>(null);
  useEffect(() => {
    const el = ref.current;
    const track = tile.track;
    if (!el || !track) return;
    track.attach(el);
    return () => {
      track.detach(el);
    };
  }, [tile.track]);
  return (
    <figure
      className={"cam" + (tile.speaking ? " speaking" : "") + (big ? " big" : "") + (tile.isMe ? " me" : "")}
      style={{ "--accent": color } as CSSProperties}
    >
      <button onClick={onToggle} aria-label={big ? `Diminuir a câmera de ${name}` : `Aumentar a câmera de ${name}`}>
        <video ref={ref} autoPlay muted playsInline />
      </button>
      <figcaption>{tile.isMe ? "Você" : name}</figcaption>
    </figure>
  );
}

function Screens({ voice, tiles }: { voice: Voice; tiles: ScreenTile[] }) {
  return (
    <div className="screens">
      {tiles.map((t) =>
        t.watching ? (
          <ScreenVideo
            key={t.key}
            tile={t}
            onStop={() => void voice.setWatching(t.identity, false)}
          />
        ) : (
          <figure key={t.key} className="screen idle">
            <p>
              <strong>{t.name}</strong> está compartilhando a tela.
            </p>
            {t.note && <p className="screen-note">{t.note}</p>}
            <button
              className="btn primary"
              disabled={t.pending}
              onClick={() => void voice.setWatching(t.identity, true)}
            >
              {t.pending ? "Entrando…" : t.note ? "Tentar de novo" : "Assistir"}
            </button>
          </figure>
        ),
      )}
    </div>
  );
}

function ScreenVideo({
  tile,
  onStop,
}: {
  tile: ScreenTile;
  onStop: () => void;
}) {
  const ref = useRef<HTMLVideoElement>(null);
  useEffect(() => {
    const el = ref.current;
    const track = tile.track;
    if (!el || !track) return;
    track.attach(el);
    return () => {
      track.detach(el);
    };
  }, [tile.track]);
  return (
    <figure className="screen">
      <video
        ref={ref}
        autoPlay
        playsInline
        muted
        onDoubleClick={() => ref.current?.requestFullscreen().catch(() => {})}
      />
      <figcaption>
        {tile.track ? tile.name : `Conectando à tela de ${tile.name}…`}
        {tile.seats && (
          <span className="screen-seats"> {tile.seats} assistindo</span>
        )}
      </figcaption>
      <div className="screen-actions">
        <button
          onClick={() => ref.current?.requestFullscreen().catch(() => {})}
        >
          Tela cheia
        </button>
        <button onClick={onStop}>Parar de assistir</button>
      </div>
    </figure>
  );
}

// ---------------------------------------------------------------- modals

function Modal({
  title,
  children,
  onClose,
  wide,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  wide?: boolean;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div
        className={"modal" + (wide ? " wide" : "")}
        role="dialog"
        aria-modal
        aria-label={title}
      >
        {title && <h2>{title}</h2>}
        {children}
      </div>
    </div>
  );
}

const QUALITY: Record<Quality, { short: string; long: string }> = {
  excellent: { short: "Conexão ótima", long: "Conexão ótima" },
  good: { short: "Conexão boa", long: "Conexão boa" },
  poor: { short: "Conexão ruim", long: "Conexão ruim: a voz dessa pessoa pode picotar. O problema é na internet dela, não na sua." },
  lost: { short: "Sem conexão", long: "Sem conexão agora: o app está tentando voltar." },
  unknown: { short: "Medindo a conexão…", long: "Medindo a conexão…" },
};

function netText(n: NetStats): string {
  const parts = [];
  if (n.rtt !== null) parts.push(`ping ${n.rtt} ms`);
  if (n.loss !== null) parts.push(`perda ${String(n.loss).replace(".", ",")}%`);
  return parts.join(", ");
}

/** Green, yellow or red dot. For me, also my ping and loss on hover. */
function QualityDot({ q, net }: { q: Quality; net?: NetStats }) {
  const extra = net ? netText(net) : "";
  const label = QUALITY[q].short + (extra ? ` · ${extra}` : "");
  return <span className={"qdot " + q} title={label} aria-label={label} role="img" />;
}

/** Per-person audio, only on this PC: how loud they sound, or silence them. */
function SeatPanel(props: {
  p: Participant;
  person: Person;
  voice: Voice;
  onProfile: (p: Person) => void;
  onClose: () => void;
}) {
  const { p, voice } = props;
  const pct = Math.round(p.volume * 100);
  return (
    <div className="seat-panel" role="group" aria-label={`Áudio de ${props.person.username}`}>
      <div className="seat-panel-head">
        <strong>{props.person.username}</strong>
        <button className="seat-panel-close" onClick={props.onClose} aria-label="Fechar">
          <CloseIcon size={14} />
        </button>
      </div>
      <p className="seat-quality">
        <QualityDot q={p.quality} /> {QUALITY[p.quality].long}
      </p>
      <label className="volume">
        <span>
          Volume para você <output>{p.silenced ? "silenciado" : `${pct}%`}</output>
        </span>
        <input
          type="range"
          min={0}
          max={200}
          step={5}
          value={pct}
          disabled={p.silenced}
          onChange={(e) => voice.setPeerVolume(p.identity, Number(e.target.value) / 100)}
          onDoubleClick={() => voice.setPeerVolume(p.identity, 1)}
          aria-valuetext={`${pct}%`}
        />
      </label>
      <label className="switch-row">
        <span>
          <strong>Silenciar para mim</strong>
          <small>Você para de ouvir essa pessoa. Ela não fica sabendo, e os outros continuam ouvindo.</small>
        </span>
        <input
          type="checkbox"
          role="switch"
          checked={p.silenced}
          onChange={(e) => voice.setPeerSilenced(p.identity, e.target.checked)}
        />
      </label>
      <div className="row">
        <button className="btn quiet small" onClick={() => voice.setPeerVolume(p.identity, 1)} disabled={p.volume === 1}>
          Voltar a 100%
        </button>
        <button className="btn quiet small" onClick={() => props.onProfile(props.person)}>
          Ver perfil
        </button>
      </div>
    </div>
  );
}

function AccountsModal({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const own = usePendingAccounts(true);
  return (
    <Modal title="Contas esperando aprovação" onClose={onClose}>
      <PendingAccounts
        list={own.list}
        onChanged={() => {
          own.refresh();
          onChanged();
        }}
      />
      <div className="row end">
        <button className="btn" onClick={onClose}>
          Fechar
        </button>
      </div>
    </Modal>
  );
}

function ProfileModal({
  person,
  onClose,
}: {
  person: Person;
  onClose: () => void;
}) {
  return (
    <Modal title="" onClose={onClose}>
      <ProfileCard person={person} />
      <IdentityCode userId={person.id} />
    </Modal>
  );
}

function Notice({
  title = "Algo não deu certo",
  text,
  onClose,
}: {
  title?: string;
  text: string;
  onClose: () => void;
}) {
  return (
    <Modal title={title} onClose={onClose}>
      <p className="pre">{text}</p>
      <div className="row end">
        <button className="btn primary" onClick={onClose}>
          Entendi
        </button>
      </div>
    </Modal>
  );
}

function InviteModal({ code, onClose }: { code: string; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <Modal title="Convite criado" onClose={onClose}>
      <p>
        Mande este código para quem você quer chamar. Ele vale por 24 horas e
        até 10 pessoas.
      </p>
      <div className="invite-code">{code}</div>
      <div className="row end">
        <button
          className="btn primary"
          onClick={() =>
            navigator.clipboard.writeText(code).then(() => {
              setCopied(true);
            })
          }
        >
          {copied ? "Código copiado" : "Copiar código"}
        </button>
      </div>
    </Modal>
  );
}

// Every external link goes through this: the user sees the exact destination first.
function LinkConfirm({ url, onClose }: { url: string; onClose: () => void }) {
  const u = new URL(url);
  return (
    <Modal title="Abrir link externo?" onClose={onClose}>
      <p>Você está saindo do Osted para:</p>
      <p className="link-preview">
        <strong>{u.protocol === "mailto:" ? u.pathname : u.hostname}</strong>
        <br />
        <span>{url}</span>
      </p>
      <div className="row end">
        <button className="btn quiet" onClick={onClose}>
          Cancelar
        </button>
        <button
          className="btn primary"
          onClick={() => ipc.openExternal(url).finally(onClose)}
        >
          Abrir no navegador
        </button>
      </div>
    </Modal>
  );
}

function GuildModal({
  canCreate,
  onClose,
  onDone,
}: {
  canCreate: boolean;
  onClose: () => void;
  onDone: (gid: string) => void;
}) {
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  return (
    <Modal title="Servidores" onClose={onClose}>
      {canCreate && (
        <>
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              api<{ id: string }>("POST", "/v1/guilds", { name })
                .then((g) => onDone(g.id))
                .catch((err) => setError(err.message));
            }}
          >
            <label>
              Criar um servidor
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={100}
                placeholder="Nome do servidor"
                required
              />
            </label>
            <button className="btn primary">Criar servidor</button>
          </form>
          <div className="or">ou</div>
        </>
      )}
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          api<{ guild_id: string }>(
            "POST",
            `/v1/invites/${encodeURIComponent(code.trim())}`,
          )
            .then((r) => onDone(r.guild_id))
            .catch((err) => setError(err.message));
        }}
      >
        <label>
          Entrar com um convite
          <input
            value={code}
            onChange={(e) => setCode(e.target.value)}
            maxLength={10}
            placeholder="Código de 10 letras"
            required
          />
        </label>
        <button className="btn">Entrar no servidor</button>
      </form>
      {error && <p className="error">{error}</p>}
    </Modal>
  );
}
