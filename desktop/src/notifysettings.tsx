// Settings tab: how and when notifications show up. Stored only on this PC.
import { useEffect, useState } from "react";
import { ipc } from "./ipc";
import { notifyPrefs, onNotifyPrefs, setNotifyPrefs } from "./notify";
import { playMention } from "./sounds";

export function NotifySettings() {
  const [p, setP] = useState(notifyPrefs);
  useEffect(() => onNotifyPrefs(() => setP(notifyPrefs())), []);
  const muted = Object.values(p.levels).filter((l) => l === "none").length;
  const all = Object.values(p.levels).filter((l) => l === "all").length;
  const row = (key: "on" | "sound" | "preview", title: string, hint: string, disabled = false) => (
    <label className="switch-row">
      <span>
        <strong>{title}</strong>
        <small>{hint}</small>
      </span>
      <input
        type="checkbox"
        role="switch"
        checked={p[key]}
        disabled={disabled}
        onChange={(e) => setNotifyPrefs({ [key]: e.target.checked })}
      />
    </label>
  );
  return (
    <div className="settings-audio">
      <section>
        <h4>Quando alguém te marcar</h4>
        {row("on", "Notificação do sistema", "Aparece no canto da tela quando o Osted está em segundo plano ou em outro canal.")}
        {row("sound", "Som de aviso", "Um toque curto junto com a notificação.")}
        {row(
          "preview",
          "Mostrar o texto da mensagem",
          "Desligado, a notificação diz só quem escreveu e onde. Útil se outras pessoas veem a sua tela.",
          !p.on,
        )}
        <div className="notify-test">
          <button
            className="btn small"
            onClick={() => {
              if (p.sound) playMention();
              if (p.on) ipc.notify("Osted", "É assim que os avisos vão aparecer.").catch(() => {});
            }}
          >
            Testar aviso
          </button>
        </div>
      </section>
      <section>
        <h4>Por canal</h4>
        <p className="settings-note">
          Cada canal avisa só quando alguém te marca. Para mudar, use o sino no topo do canal: todas as mensagens, só menções ou
          silenciado.
          {(muted > 0 || all > 0) &&
            ` Agora: ${[muted ? `${muted} silenciado${muted > 1 ? "s" : ""}` : "", all ? `${all} com todas as mensagens` : ""].filter(Boolean).join(", ")}.`}
        </p>
      </section>
    </div>
  );
}
