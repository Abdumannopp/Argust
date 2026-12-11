import { describe, expect, it } from "vitest";
import type { ExecutedAction } from "./api";
import { underAttackState } from "./edge-state";

const a = (action_id: string, created_at: string): ExecutedAction => ({ id: created_at, action_id, input: {}, target: "cloudflare zone", status: "executed", created_at, result: null });

describe("Under Attack mode state", () => {
  it("is off when Argust never changed it", () => {
    expect(underAttackState([a("host.isolate", "2026-12-11T09:00:00Z")])).toEqual({ on: false, since: null });
  });
  it("the newest edge action decides, whatever order the list comes in", () => {
    expect(underAttackState([a("edge.under_attack", "2026-12-11T09:00:00Z"), a("edge.normal", "2026-12-11T08:00:00Z")])).toEqual({ on: true, since: "2026-12-11T09:00:00Z" });
    expect(underAttackState([a("edge.under_attack", "2026-12-11T08:00:00Z"), a("edge.normal", "2026-12-11T09:30:00Z")])).toEqual({ on: false, since: "2026-12-11T09:30:00Z" });
  });
});
