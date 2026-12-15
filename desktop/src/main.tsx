import { Component, StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { installDiagnostics } from "./diag";
installDiagnostics();
import App from "./App";
import { TitleBar } from "./titlebar";
import { applyTheme, savedTheme } from "./theme";
import "@fontsource-variable/bricolage-grotesque/opsz.css";
import "@fontsource-variable/atkinson-hyperlegible-next";
import "./styles.css";

applyTheme(savedTheme());

// No context menu "Inspect"/"Reload" in release builds.
if (import.meta.env.PROD) {
  window.addEventListener("contextmenu", (e) => {
    const t = e.target as HTMLElement;
    if (!t.closest("input, textarea")) e.preventDefault();
  });
}

/** If something breaks while drawing the screen, offer a reload instead of a blank window. */
class Recover extends Component<{ children: ReactNode }, { error: string | null }> {
  state = { error: null as string | null };
  static getDerivedStateFromError(e: unknown) {
    return { error: String((e as Error)?.message ?? e) };
  }
  componentDidCatch(e: unknown) {
    console.error("tela quebrou", e);
  }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="crash">
        <h1>Algo deu errado nesta tela</h1>
        <p>Suas conversas e sua conta estão seguras. Recarregar costuma resolver.</p>
        <button className="btn primary" onClick={() => location.reload()}>
          Recarregar
        </button>
        <small>{this.state.error}</small>
      </div>
    );
  }
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <TitleBar />
    <div className="frame">
      <Recover>
        <App />
      </Recover>
    </div>
  </StrictMode>,
);
