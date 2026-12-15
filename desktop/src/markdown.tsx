// Restricted Markdown renderer.
//
// It turns message text into React elements directly: no HTML string is ever
// built and nothing goes through innerHTML, so user content cannot inject markup.
// Links are rendered as buttons that open only http(s)/mailto, after showing
// the real destination (see App: link confirmation).
import { Fragment, type ReactNode } from "react";

export type RenderOpts = {
  onLink: (url: string) => void;
  mentionName: (userId: string) => string;
  selfId?: string;
};

const MAX_DEPTH = 4;
const ALLOWED_PROTOCOLS = new Set(["http:", "https:", "mailto:"]);

/** Returns a normalised URL if it is safe to open, otherwise null. */
export function safeUrl(raw: string): URL | null {
  try {
    const u = new URL(raw);
    if (!ALLOWED_PROTOCOLS.has(u.protocol)) return null;
    if (u.username || u.password) return null; // "https://bank.com@evil.com" tricks
    return u;
  } catch {
    return null;
  }
}

type Rule = { re: RegExp; render: (m: RegExpExecArray, key: string, depth: number, o: RenderOpts) => ReactNode };

const rules: Rule[] = [
  { re: /`([^`\n]+)`/, render: (m, k) => <code key={k}>{m[1]}</code> },
  {
    re: /\[([^\]\n]{1,200})\]\(([^)\s]{1,2048})\)/,
    render: (m, k, d, o) => {
      const u = safeUrl(m[2]);
      if (!u) return <Fragment key={k}>{m[0]}</Fragment>;
      // Masked link: always show the real host next to the text.
      return (
        <span key={k} className="masked-link">
          <button type="button" className="link" title={u.href} onClick={() => o.onLink(u.href)}>
            {inline(m[1], d + 1, o)}
          </button>
          <span className="link-host"> ({u.protocol === "mailto:" ? u.pathname : u.hostname})</span>
        </span>
      );
    },
  },
  {
    re: /\bhttps?:\/\/[^\s<>]+[^\s<>.,:;"')\]!?]/,
    render: (m, k, _d, o) => {
      const u = safeUrl(m[0]);
      if (!u) return <Fragment key={k}>{m[0]}</Fragment>;
      return (
        <button key={k} type="button" className="link" title={u.href} onClick={() => o.onLink(u.href)}>
          {m[0]}
        </button>
      );
    },
  },
  { re: /\*\*([\s\S]+?)\*\*/, render: (m, k, d, o) => <strong key={k}>{inline(m[1], d + 1, o)}</strong> },
  { re: /~~([\s\S]+?)~~/, render: (m, k, d, o) => <s key={k}>{inline(m[1], d + 1, o)}</s> },
  {
    re: /\|\|([\s\S]+?)\|\|/,
    render: (m, k, d, o) => (
      <span key={k} className="spoiler" tabIndex={0} onClick={(e) => e.currentTarget.classList.add("revealed")}>
        {inline(m[1], d + 1, o)}
      </span>
    ),
  },
  { re: /\*([^*\n]+)\*|_([^_\n]+)_/, render: (m, k, d, o) => <em key={k}>{inline(m[1] ?? m[2], d + 1, o)}</em> },
  {
    re: /<@([0-9a-fA-F-]{36})>/,
    render: (m, k, _d, o) => (
      <span key={k} className={"mention" + (m[1] === o.selfId ? " me" : "")}>@{o.mentionName(m[1])}</span>
    ),
  },
  { re: /@(everyone|here)\b/, render: (m, k) => <span key={k} className="mention">@{m[1]}</span> },
];

function inline(text: string, depth: number, o: RenderOpts): ReactNode[] {
  if (depth > MAX_DEPTH) return [text];
  const out: ReactNode[] = [];
  let rest = text;
  let n = 0;
  while (rest.length > 0) {
    let best: { m: RegExpExecArray; rule: Rule } | null = null;
    for (const rule of rules) {
      const m = rule.re.exec(rest);
      if (m && (!best || m.index < best.m.index)) best = { m, rule };
    }
    if (!best) {
      out.push(rest);
      break;
    }
    if (best.m.index > 0) out.push(rest.slice(0, best.m.index));
    out.push(best.rule.render(best.m, `${depth}-${n++}`, depth, o));
    rest = rest.slice(best.m.index + best.m[0].length);
  }
  return out;
}

function lines(text: string, o: RenderOpts, keyBase: string): ReactNode[] {
  const out: ReactNode[] = [];
  const ls = text.split("\n");
  let quote: string[] = [];
  const flush = (i: number) => {
    if (quote.length) {
      out.push(
        <blockquote key={`${keyBase}-q${i}`}>{lines(quote.join("\n"), o, `${keyBase}-q${i}`)}</blockquote>,
      );
      quote = [];
    }
  };
  ls.forEach((line, i) => {
    if (line.startsWith("> ")) {
      quote.push(line.slice(2));
      return;
    }
    flush(i);
    out.push(<Fragment key={`${keyBase}-${i}`}>{inline(line, 0, o)}</Fragment>);
    if (i < ls.length - 1) out.push(<br key={`${keyBase}-br${i}`} />);
  });
  flush(ls.length);
  return out;
}

export function renderMarkdown(text: string, o: RenderOpts): ReactNode {
  const parts = text.split(/```(?:[a-zA-Z0-9_+-]{0,20}\n)?([\s\S]*?)```/g);
  // split with one capture group: even indexes are prose, odd are code blocks
  return parts.map((p, i) =>
    i % 2 === 1 ? (
      <pre key={i}>
        <code>{p}</code>
      </pre>
    ) : (
      <Fragment key={i}>{lines(p, o, String(i))}</Fragment>
    ),
  );
}
