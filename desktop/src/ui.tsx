import { useEffect, useState, type CSSProperties, type ReactNode } from "react";
import emblemSrc from "./assets/emblem.webp";
import mascotSrc from "./assets/mascot.webp";

// Personal colours a user can pick. Chosen to stay readable on the indigo base.
export const ACCENTS = ["#FF9E7A", "#7BE0C3", "#7CC4FF", "#C59BFF", "#F5D76E", "#FF86B0", "#9FE870", "#FFB86B"];
export const ACCENT_NAMES = ["Pêssego", "Menta", "Céu", "Lilás", "Limão", "Rosa", "Broto", "Âmbar"];

export const accent = (i: number | undefined) => ACCENTS[(i ?? 0) % ACCENTS.length];

let apiBase = "http://localhost:8080";
export const setApiBase = (u: string) => (apiBase = u.replace(/\/$/, ""));
export const avatarUrl = (userId: string, hash: string) => `${apiBase}/v1/avatars/${userId}/${hash}`;
export const fileUrl = (path: string) => `${apiBase}${path}`;

export type Person = { id: string; username: string; avatar: string | null; accent: number; status?: string; bio?: string };

export function Avatar({ person, size = 36, ring }: { person: Pick<Person, "id" | "username" | "avatar" | "accent">; size?: number; ring?: boolean }) {
  const style = { "--size": `${size}px`, "--accent": accent(person.accent) } as CSSProperties;
  const initials = person.username.slice(0, 2);
  return (
    <span className={"avatar" + (ring ? " ring" : "")} style={style} aria-hidden>
      {person.avatar ? <img src={avatarUrl(person.id, person.avatar)} alt="" draggable={false} /> : <span className="avatar-initials">{initials}</span>}
    </span>
  );
}

const icon = (d: ReactNode, label?: string) =>
  function Icon({ size = 18 }: { size?: number }) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden={!label} role={label ? "img" : undefined} aria-label={label}>
        {d}
      </svg>
    );
  };

export const MicIcon = icon(<><rect x="9" y="3" width="6" height="11" rx="3" /><path d="M5 11a7 7 0 0 0 14 0M12 18v3" /></>);
export const MicOffIcon = icon(<><path d="M15 9.3V6a3 3 0 0 0-5.7-1.3M9 9v2a3 3 0 0 0 5.1 2.1M19 11a7 7 0 0 1-1.2 3.9M5 11a7 7 0 0 0 10.4 6.1M12 18v3M3 3l18 18" /></>);
export const ScreenIcon = icon(<><rect x="3" y="4" width="18" height="12" rx="2" /><path d="M8 20h8M12 16v4" /></>);
export const CameraIcon = icon(<><rect x="3" y="6" width="13" height="12" rx="2" /><path d="m16 10 5-3v10l-5-3" /></>);
export const CameraOffIcon = icon(<><path d="M16 16v1a1 1 0 0 1-1 1H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h1M10 6h5a1 1 0 0 1 1 1v3l5-3v10M3 3l18 18" /></>);
export const LeaveIcon = icon(<><path d="M15 12H4M8 8l-4 4 4 4M13 4h5a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-5" /></>);
export const GearIcon = icon(<><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z" /></>);
export const SendIcon = icon(<><path d="M5 12h14M13 6l6 6-6 6" /></>);
export const PlusIcon = icon(<path d="M12 5v14M5 12h14" />);
export const SpeakerIcon = icon(<><path d="M11 5 6 9H3v6h3l5 4z" /><path d="M15.5 8.5a5 5 0 0 1 0 7M18.5 5.5a9 9 0 0 1 0 13" /></>);
export const SpeakerOffIcon = icon(<><path d="M11 5 6 9H3v6h3l5 4z" /><path d="M16 9l5 6M21 9l-5 6" /></>);
export const HashIcon = icon(<path d="M5 9h14M5 15h14M10 3 8 21M16 3l-2 18" />);
export const ClipIcon = icon(<path d="m20 11.5-8.3 8.3a5 5 0 0 1-7.1-7.1l8.6-8.6a3.3 3.3 0 0 1 4.7 4.7l-8.6 8.6a1.7 1.7 0 0 1-2.4-2.4l7.9-7.9" />);
export const FileIcon = icon(<><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" /><path d="M14 3v5h5" /></>);
export const DownloadIcon = icon(<><path d="M12 4v11M7 10l5 5 5-5M5 20h14" /></>);
export const CloseIcon = icon(<path d="M6 6l12 12M18 6 6 18" />);
export const BellIcon = icon(<><path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z" /><path d="M10 20.5a2 2 0 0 0 4 0" /></>);
export const BellOffIcon = icon(<><path d="M6 16V11a6 6 0 0 1 9.5-4.9M18 11v5l1.5 2H8" /><path d="M10 20.5a2 2 0 0 0 4 0M4 4l16 16" /></>);
export const VerifiedIcon = icon(<><path d="M12 3 5 6v5c0 4.5 3 8.3 7 10 4-1.7 7-5.5 7-10V6z" /><path d="m9 12 2 2 4-4" /></>);
export const TrashIcon = icon(<><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" /></>);

// Fixed "waveform" so the mark always looks the same.
const LEVELS = [0.42, 0.78, 0.56, 1, 0.68, 0.36, 0.88, 0.5, 0.72, 0.3, 0.94, 0.6, 0.46, 0.82];

/** The Osted mark: a short run of sound bars. */
export function Bars({ count = 5, className = "" }: { count?: number; className?: string }) {
  return (
    <span className={"bars " + className} aria-hidden>
      {Array.from({ length: count }, (_, i) => (
        <span key={i} style={{ "--i": i, height: `${LEVELS[i % LEVELS.length] * 100}%` } as CSSProperties} />
      ))}
    </span>
  );
}

// ------------------------------------------------------------------ mascot

type Move = "" | "hop" | "spin";

/** Ask the brand mascot to react: a hop (message sent) or a spin (joined voice). */
export const cheer = (move: Exclude<Move, ""> = "hop") => window.dispatchEvent(new CustomEvent("osted:cheer", { detail: move }));

export function Emblem({ className = "" }: { className?: string }) {
  return <img src={emblemSrc} alt="Osted: seu bate-papo divertido com 100% mais resenha" className={"emblem " + className} draggable={false} />;
}

export function Mascot({ size = 40, className = "", listen = false }: { size?: number; className?: string; listen?: boolean }) {
  const [move, setMove] = useState<Move>("");
  useEffect(() => {
    if (!listen) return;
    let t: number | undefined;
    const on = (e: Event) => {
      setMove("");
      window.clearTimeout(t);
      // restart the animation even if it is already playing
      requestAnimationFrame(() => setMove((e as CustomEvent<Move>).detail || "hop"));
      t = window.setTimeout(() => setMove(""), 900);
    };
    window.addEventListener("osted:cheer", on);
    return () => {
      window.removeEventListener("osted:cheer", on);
      window.clearTimeout(t);
    };
  }, [listen]);
  return (
    <img
      src={mascotSrc}
      alt=""
      aria-hidden
      draggable={false}
      className={["mascot", className, move].filter(Boolean).join(" ")}
      style={{ width: size, height: size } as CSSProperties}
    />
  );
}

export function LockIcon() {
  return (
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <rect x="4.5" y="10.5" width="15" height="10" rx="2.5" />
      <path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" />
    </svg>
  );
}
