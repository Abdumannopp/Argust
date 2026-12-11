"use client";

import { useCallback, useEffect, useState } from "react";
import { Zap, Loader2 } from "lucide-react";
import ErrorNotice from "@/components/ErrorNotice";
import { getExecutedActions, proposeResponse } from "@/lib/api";
import { underAttackState } from "@/lib/edge-state";
import { useLanguage } from "@/lib/i18n/LanguageContext";
import { timeAgo } from "@/lib/i18n/format";

/**
 * During a flood (DDoS): turn Cloudflare's Under Attack mode on, and off again, through the workspace's Cloudflare
 * response connection. Only an administrator can press it; the server checks again (protection on, a connection
 * present) and records it. Argust never turns it on by itself — the ddos_defense skill only recommends it.
 */
export default function EdgeResponseCard({ isAdmin }: { isAdmin: boolean }) {
  const { t, locale } = useLanguage();
  const m = t.defense.edge;
  const [state, setState] = useState<{ on: boolean; since: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [note, setNote] = useState<string | null>(null);

  const load = useCallback(async () => {
    try { setState(underAttackState((await getExecutedActions()).actions)); } catch { setState({ on: false, since: null }); }
  }, []);
  useEffect(() => { load(); }, [load]);

  async function change(on: boolean) {
    if (!window.confirm(on ? m.confirmOn : m.confirmOff)) return;
    setBusy(true); setError(null); setNote(null);
    try {
      const r = await proposeResponse(on ? "edge.under_attack" : "edge.normal", {}, on ? m.reasonOn : m.reasonOff);
      const s = r.action.status;
      setNote(s === "executed" ? (on ? m.turnedOn : m.turnedOff) : s === "failed" ? m.failed(r.action.error ?? "") : s === "denied" ? m.denied : m.other(s));
      await load();
    } catch (err) { setError(err); } finally { setBusy(false); }
  }

  return (
    <section className="lg-surface p-4 mt-4" data-testid="edge-response">
      <div className="flex items-center gap-2 mb-1">
        <Zap size={14} className="text-ink-muted" />
        <h2 className="text-ink text-sm font-semibold">{m.title}</h2>
      </div>
      <p className="text-ink-muted text-xs">{m.intro}</p>
      <ErrorNotice error={error} />
      {state && (
        <p className="text-ink text-sm mt-2" data-testid="edge-state">
          {state.on ? m.stateOn : m.stateOff}
          {state.since && <span className="text-ink-faint text-[11px]"> · {m.since(timeAgo(state.since, locale))}</span>}
        </p>
      )}
      {note && <p className="text-ink-soft text-sm mt-2" data-testid="edge-note">{note}</p>}
      {isAdmin ? (
        <div className="flex flex-wrap gap-2 mt-3">
          <button disabled={busy} onClick={() => change(true)} className="lg-button-secondary" data-testid="edge-on">
            {busy ? <Loader2 size={13} className="animate-spin" /> : <Zap size={13} />}{m.turnOn}
          </button>
          <button disabled={busy} onClick={() => change(false)} className="lg-button-secondary" data-testid="edge-off">{m.turnOff}</button>
        </div>
      ) : (
        <p className="text-ink-faint text-xs mt-2">{m.adminOnly}</p>
      )}
      <p className="text-ink-faint text-[11px] mt-2">{m.note}</p>
    </section>
  );
}
