// The window's own title bar, drawn by the app so it matches the theme instead
// of the system's grey strip. Empty on purpose: the logo is right below it.
// Drag it to move the window, double-click to maximize.
import { useEffect, useState } from "react";
import { appWindow } from "./ipc";

export function TitleBar() {
  const [max, setMax] = useState(false);
  useEffect(() => {
    if (!appWindow.available) return;
    let alive = true;
    const read = () => void appWindow.isMaximized().then((m) => alive && setMax(m)).catch(() => {});
    read();
    window.addEventListener("resize", read);
    return () => {
      alive = false;
      window.removeEventListener("resize", read);
    };
  }, []);
  if (!appWindow.available) return null;
  return (
    <header
      className="titlebar"
      data-tauri-drag-region
      onDoubleClick={(e) => e.target === e.currentTarget && !("__TAURI_INTERNALS__" in window) && void appWindow.toggleMaximize()}
    >
      <div className="titlebar-controls">
        <button className="tb-btn" onClick={() => void appWindow.minimize()} aria-label="Minimizar" title="Minimizar">
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden>
            <path d="M0 5.5h10" />
          </svg>
        </button>
        <button
          className="tb-btn"
          onClick={() => void appWindow.toggleMaximize()}
          aria-label={max ? "Restaurar" : "Maximizar"}
          title={max ? "Restaurar" : "Maximizar"}
        >
          {max ? (
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden>
              <path d="M2.5 2.5V.5h7v7h-2M.5 2.5h7v7h-7z" />
            </svg>
          ) : (
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden>
              <path d="M.5.5h9v9h-9z" />
            </svg>
          )}
        </button>
        <button className="tb-btn close" onClick={() => void appWindow.close()} aria-label="Fechar" title="Fechar">
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden>
            <path d="M.5.5l9 9M9.5.5l-9 9" />
          </svg>
        </button>
      </div>
    </header>
  );
}
