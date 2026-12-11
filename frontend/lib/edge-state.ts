import type { ExecutedAction } from "@/lib/api";

/**
 * Whether Cloudflare's Under Attack mode is on, as far as Argust's own record goes: the newest of the two edge
 * actions Argust carried out decides. If someone changed it in Cloudflare's own dashboard, this does not know.
 */
export function underAttackState(actions: ExecutedAction[]): { on: boolean; since: string | null } {
  const newest = [...actions]
    .filter((a) => a.action_id === "edge.under_attack" || a.action_id === "edge.normal")
    .sort((x, y) => Date.parse(y.created_at) - Date.parse(x.created_at))[0];
  if (!newest) return { on: false, since: null };
  return { on: newest.action_id === "edge.under_attack", since: newest.created_at };
}
