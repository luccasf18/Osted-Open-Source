// Attachments: picking/pasting/dropping files in the composer, and showing
// them inside messages. Files are encrypted on this PC before upload and
// decrypted here after download (msgcrypto.ts): the server only sees opaque
// bytes. Images, video and audio play inline; everything else is saved.
import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { uploadAttachment } from "./ipc";
import { messageCrypto, type FileMeta } from "./msgcrypto";
import type { Attachment } from "./types";
import { riskByName, riskOf, type FileRisk } from "./filecheck";
import { CloseIcon, DownloadIcon, FileIcon } from "./ui";

export const MAX_FILES = 10;
const MAX_BYTES = 50 * 1024 * 1024;
const MAX_IMAGE_BYTES = 15 * 1024 * 1024;

export function formatSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / (1024 * 1024)).toFixed(n < 10 * 1024 * 1024 ? 1 : 0).replace(".", ",")} MB`;
}

export type Pending = {
  key: string;
  file: File;
  preview?: string; // local object URL, images only
  status: "uploading" | "ready" | "error";
  attachment?: Attachment;
  /** Name, type and the file's own key: travels inside the encrypted message. */
  meta?: FileMeta;
  error?: string;
};

/** Uploads files as soon as they are added, so sending is instant. */
export function usePendingUploads(channelId: string) {
  const [items, setItems] = useState<Pending[]>([]);
  const live = useRef(items);
  live.current = items;

  // Object URLs are freed when the channel changes or the view goes away.
  useEffect(
    () => () => {
      live.current.forEach((p) => p.preview && URL.revokeObjectURL(p.preview));
      setItems([]);
    },
    [channelId],
  );

  const add = useCallback(
    (files: File[]) => {
      const room = MAX_FILES - live.current.length;
      const fresh: Pending[] = files.slice(0, Math.max(0, room)).map((file) => {
        const isImage = file.type.startsWith("image/") && file.type !== "image/svg+xml";
        const tooBig = file.size > (isImage ? MAX_IMAGE_BYTES : MAX_BYTES);
        return {
          key: crypto.randomUUID(),
          file,
          preview: isImage && !tooBig ? URL.createObjectURL(file) : undefined,
          status: tooBig || file.size === 0 ? "error" : "uploading",
          error: tooBig ? `Grande demais: até ${isImage ? 15 : 50} MB` : file.size === 0 ? "Arquivo vazio" : undefined,
        };
      });
      setItems((cur) => [...cur, ...fresh]);
      for (const p of fresh) {
        if (p.status !== "uploading") continue;
        messageCrypto
          .encryptFile(p.file)
          .then(async ({ bytes, meta }) => {
            const a = await uploadAttachment(channelId, bytes);
            const full: FileMeta = { ...meta, id: a.id };
            setItems((cur) => cur.map((x) => (x.key === p.key ? { ...x, status: "ready", attachment: a, meta: full } : x)));
          })
          .catch((e: Error) => setItems((cur) => cur.map((x) => (x.key === p.key ? { ...x, status: "error", error: e.message } : x))));
      }
    },
    [channelId],
  );

  const remove = useCallback((key: string) => {
    setItems((cur) => {
      const p = cur.find((x) => x.key === key);
      if (p?.preview) URL.revokeObjectURL(p.preview);
      return cur.filter((x) => x.key !== key);
    });
  }, []);

  const clear = useCallback(() => {
    setItems((cur) => {
      cur.forEach((p) => p.preview && URL.revokeObjectURL(p.preview));
      return [];
    });
  }, []);

  return {
    items,
    add,
    remove,
    clear,
    busy: items.some((p) => p.status === "uploading"),
    failed: items.some((p) => p.status === "error"),
    ids: items.filter((p) => p.status === "ready").map((p) => p.attachment!.id),
    metas: items.filter((p) => p.status === "ready").map((p) => p.meta!),
  };
}

/** The row of files waiting to be sent, above the text box. */
export function PendingTray({ items, onRemove }: { items: Pending[]; onRemove: (key: string) => void }) {
  if (items.length === 0) return null;
  return (
    <ul className="tray" aria-label="Arquivos para enviar">
      {items.map((p) => (
        <li key={p.key} className={"tray-item " + p.status}>
          {p.preview ? <img src={p.preview} alt="" /> : <span className="tray-icon"><FileIcon size={20} /></span>}
          <span className="tray-name" title={p.file.name}>{p.file.name}</span>
          <span className="tray-state">
            {p.status === "uploading" ? "Enviando…" : p.status === "error" ? p.error : formatSize(p.meta?.size ?? p.file.size)}
          </span>
          <button type="button" className="tray-remove" onClick={() => onRemove(p.key)} aria-label={`Tirar ${p.file.name}`}>
            <CloseIcon size={14} />
          </button>
        </li>
      ))}
    </ul>
  );
}

/** Decrypts a file when asked (or at once, for pictures), and gives a local link. */
function useOpened(a: Attachment, auto: boolean) {
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const open = useCallback(() => {
    setBusy(true);
    setError("");
    return messageCrypto
      .openFile(a)
      .then((u) => {
        setUrl(u);
        return u;
      })
      .catch((e: Error) => {
        setError(e.message);
        return null;
      })
      .finally(() => setBusy(false));
  }, [a]);
  useEffect(() => {
    if (auto) void open();
  }, [auto, open]);
  return { url, error, busy, open };
}

function save(url: string, name: string) {
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
}

function ImageItem({ a, onImage }: { a: Attachment; onImage: (a: Attachment, url: string) => void }) {
  const f = useOpened(a, true);
  return (
    <button className="att-image" onClick={() => f.url && onImage(a, f.url)} aria-label={`Abrir ${a.name}`}>
      {f.url ? (
        <img src={f.url} alt={a.name} width={a.width} height={a.height} draggable={false} />
      ) : (
        <span className="att-wait" style={{ aspectRatio: a.width && a.height ? `${a.width} / ${a.height}` : undefined }}>
          {f.error || "Abrindo…"}
        </span>
      )}
    </button>
  );
}

function MediaItem({ a }: { a: Attachment }) {
  const f = useOpened(a, false);
  if (f.url) {
    return a.kind === "video" ? (
      <video className="att-video" src={f.url} controls autoPlay />
    ) : (
      <div className="att-audio">
        <span>{a.name}</span>
        <audio src={f.url} controls autoPlay />
      </div>
    );
  }
  return (
    <div className="att-file">
      <FileIcon size={22} />
      <span className="att-file-name" title={a.name}>{a.name}</span>
      <span className="att-file-size">{f.error || formatSize(a.size)}</span>
      <button className="att-download" onClick={() => void f.open()} disabled={f.busy} aria-label={`Tocar ${a.name}`} title="Tocar">
        {f.busy ? "…" : "▶"}
      </button>
    </div>
  );
}

function FileItem({ a }: { a: Attachment }) {
  const f = useOpened(a, false);
  const [ask, setAsk] = useState<{ risk: FileRisk & { level: "runs" }; url: string } | null>(null);
  const byName = riskByName(a.name);
  return (
    <div className={"att-file" + (byName.level === "runs" ? " risky" : "")}>
      <FileIcon size={22} />
      <span className="att-file-name" title={a.name}>{a.name}</span>
      <span className="att-file-size">{f.error || formatSize(a.size)}</span>
      <button
        className="att-download"
        onClick={async () => {
          const u = f.url ?? (await f.open());
          if (!u) return;
          const risk = riskOf(a.name, messageCrypto.head(a.id));
          if (risk.level === "runs") setAsk({ risk, url: u });
          else save(u, a.name);
        }}
        disabled={f.busy}
        aria-label={`Baixar ${a.name}`}
        title="Baixar"
      >
        <DownloadIcon size={16} />
      </button>
      {byName.level === "runs" && <span className="att-risk">Programa ou script: pode mexer no seu PC</span>}
      {byName.level === "pack" && <span className="att-risk soft">Arquivo compactado: veja o que tem dentro antes de abrir</span>}
      {ask && (
        <RiskDialog
          name={a.name}
          risk={ask.risk}
          onCancel={() => setAsk(null)}
          onSave={() => {
            save(ask.url, a.name);
            setAsk(null);
          }}
        />
      )}
    </div>
  );
}

/** Stops before a file that can run code is saved. Cancel is the default. */
function RiskDialog(props: { name: string; risk: FileRisk & { level: "runs" }; onCancel: () => void; onSave: () => void }) {
  const { risk } = props;
  const cancel = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    cancel.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && props.onCancel();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [props.onCancel]);
  const what =
    risk.reason === "content"
      ? risk.disguised
        ? `O nome termina em .${risk.disguised}, mas por dentro este arquivo é um ${risk.ext}. Arquivo que esconde o que é quase sempre é golpe.`
        : `Por dentro este arquivo é um ${risk.ext}, mesmo sem dizer isso no nome.`
      : risk.disguised
        ? `O nome finge ser .${risk.disguised}, mas o arquivo é .${risk.ext}: um programa disfarçado. Isso quase sempre é golpe.`
        : `Arquivos .${risk.ext} podem rodar comandos no seu computador quando abertos.`;
  return createPortal(
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && props.onCancel()}>
      <div className="modal risk-modal" role="alertdialog" aria-modal aria-labelledby="risk-title" aria-describedby="risk-body">
        <h2 id="risk-title">Este arquivo pode mexer no seu PC</h2>
        <div id="risk-body" className="risk-body">
          <p className="risk-name">{props.name}</p>
          <p>{what}</p>
          <p>
            É o jeito mais comum de invadir o PC de alguém entre amigos ("testa meu jogo", "olha essa foto"). Se a conta de um
            amigo foi invadida, a mensagem parece vir dele.
          </p>
          <p>Só baixe se você estava esperando este arquivo. Na dúvida, pergunte por voz se foi ele mesmo que mandou.</p>
        </div>
        <div className="risk-actions">
          <button ref={cancel} className="btn primary" onClick={props.onCancel}>
            Não baixar
          </button>
          <button className="btn danger" onClick={props.onSave}>
            Baixar mesmo assim
          </button>
        </div>
      </div>
    </div>,
    document.body,
  );
}

/** Files inside a sent message. */
export function AttachmentList({ items, onImage }: { items: Attachment[]; onImage: (a: Attachment, url: string) => void }) {
  if (items.length === 0) return null;
  return (
    <div className="attachments">
      {items.map((a) =>
        a.kind === "image" ? (
          <ImageItem key={a.id} a={a} onImage={onImage} />
        ) : a.kind === "video" || a.kind === "audio" ? (
          <MediaItem key={a.id} a={a} />
        ) : (
          <FileItem key={a.id} a={a} />
        ),
      )}
    </div>
  );
}

/** Full-size image over the app. Esc or a click outside closes it. */
export function Lightbox({ item, url, onClose }: { item: Attachment; url: string; onClose: () => void }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  // Drawn on <body>: the chat panel has a blur filter, which would trap a
  // full-window overlay inside the panel's narrow box.
  return createPortal(
    <div className="lightbox" role="dialog" aria-modal aria-label={item.name} onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <img src={url} alt={item.name} />
      <div className="lightbox-bar">
        <span>{item.name}</span>
        <button onClick={() => save(url, item.name)}>Salvar</button>
        <button onClick={onClose} aria-label="Fechar">
          <CloseIcon size={16} />
        </button>
      </div>
    </div>,
    document.body,
  );
}
