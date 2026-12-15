// Account approval, for the owner only: new sign-ups wait here until approved.
import { useCallback, useEffect, useState } from "react";
import { api } from "./ipc";

export type PendingAccount = { id: string; username: string; email: string; created_at: string };

/** Pending sign-ups, refreshed every minute while the app is open (owners only). */
export function usePendingAccounts(isAdmin: boolean) {
  const [list, setList] = useState<PendingAccount[]>([]);
  const refresh = useCallback(() => {
    if (!isAdmin) return;
    api<PendingAccount[]>("GET", "/v1/admin/accounts/pending")
      .then(setList)
      .catch(() => {});
  }, [isAdmin]);
  useEffect(() => {
    refresh();
    if (!isAdmin) return;
    const t = window.setInterval(refresh, 60_000);
    return () => window.clearInterval(t);
  }, [isAdmin, refresh]);
  return { list, refresh };
}

export function PendingAccounts({ list, onChanged }: { list: PendingAccount[]; onChanged: () => void }) {
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  async function act(acc: PendingAccount, approve: boolean) {
    setBusy(acc.id);
    setError("");
    try {
      if (approve) await api("POST", `/v1/admin/accounts/${acc.id}/approve`);
      else await api("DELETE", `/v1/admin/accounts/${acc.id}`);
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy("");
    }
  }

  if (list.length === 0) {
    return <p className="hint">Ninguém esperando. Quando alguém criar uma conta, ela aparece aqui para você aprovar.</p>;
  }
  return (
    <div className="stack">
      <p className="hint">Só aprove quem você conhece. Recusar apaga o cadastro; a pessoa pode tentar de novo depois.</p>
      <ul className="pending-list">
        {list.map((a) => (
          <li key={a.id}>
            <div className="pending-who">
              <strong>{a.username}</strong>
              <span>{a.email}</span>
              <time>
                {new Date(a.created_at).toLocaleString("pt-BR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" })}
              </time>
            </div>
            <button className="btn quiet small" disabled={!!busy} onClick={() => act(a, false)}>
              Recusar
            </button>
            <button className="btn primary small" disabled={!!busy} onClick={() => act(a, true)}>
              {busy === a.id ? "…" : "Aprovar"}
            </button>
          </li>
        ))}
      </ul>
      {error && <p className="error">{error}</p>}
    </div>
  );
}
