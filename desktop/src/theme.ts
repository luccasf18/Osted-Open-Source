// Color themes. Each one only swaps the base colors (CSS variables); the
// peach of the logo and each person's own color stay the same everywhere.
export type ThemeId = "noite" | "grafite" | "mar" | "acai";

export const THEMES: { id: ThemeId; label: string; detail: string; swatch: [string, string, string] }[] = [
  { id: "noite", label: "Noite", detail: "O roxo-azulado original do Osted.", swatch: ["#15123a", "#2a2663", "#ffa552"] },
  { id: "grafite", label: "Grafite", detail: "Cinza escuro neutro, sem cor no fundo.", swatch: ["#121214", "#25252b", "#ffa552"] },
  { id: "mar", label: "Mar", detail: "Azul-petróleo, puxado para o azul do mascote.", swatch: ["#0b1820", "#1a313e", "#ffa552"] },
  { id: "acai", label: "Açaí", detail: "Roxo profundo, mais quente.", swatch: ["#1a0f24", "#321d44", "#ffa552"] },
];

const KEY = "osted.theme";

export function savedTheme(): ThemeId {
  try {
    const t = localStorage.getItem(KEY) as ThemeId | null;
    return THEMES.some((x) => x.id === t) ? (t as ThemeId) : "noite";
  } catch {
    return "noite";
  }
}

export function applyTheme(id: ThemeId) {
  document.documentElement.dataset.theme = id;
  try {
    localStorage.setItem(KEY, id);
  } catch {
    /* preference just won't persist */
  }
}
