import net from "node:net";
import { z } from "zod";
import { localIpFacts, SEVERITY_POINTS } from "../knowledge.js";
import { THREAT_SIGNS, THREAT_SOURCES } from "../threats.js";
import { proposedActionSchema, riskLevel, untrustedSummarySchema, type SecurityEvent, type SkillDefinition } from "../types.js";
import { assemblyOf, clip, eventText, HOUR_MS, isoMinusHours, levelOf, propose } from "./common.js";

/*
 * Vanguard: is a site or server being flooded (DDoS), and what would stop it.
 *
 * It reads the alerts that reached Argust and looks, per target, for the three
 * marks of a flood: many different addresses converging on one target, a jump
 * in volume against the 24 hours before, and sensors that say so themselves
 * (Cloudflare, a firewall or a web server reporting a flood or a rate limit).
 *
 * Argust is not in the path of the traffic, so it cannot absorb a flood: the
 * flood is stopped at the edge (Cloudflare, the hosting provider). This skill
 * says which edge step fits — Under Attack mode, a rate-limiting rule, blocking
 * a few addresses when only a few attack — and, like every skill, does none of
 * it. A person turns on Under Attack mode (Dashboard → Defense, through a
 * Cloudflare response connection) or acts in Cloudflare directly.
 */

const BUCKET_MS = 5 * 60_000;
const BASELINE_HOURS = 24;
const MAX_REQUESTS_PER_EVENT = 1_000_000_000;

const FLOOD_SIGNS = THREAT_SIGNS.filter((s) => s.threat === "ddos");
const EDGE_SOURCE = /\b(?:cloudflare|fortigate|fortinet|waf|firewall|nginx|apache|iis|haproxy|load balancer|akamai|imperva|f5)\b/i;

/**
 * How many requests one alert stands for. Edge sensors send one alert for many requests
 * ("Cloudflare blocked 1234 requests from …"); everything else counts as one. The number
 * comes from untrusted text, so it is only ever used for ranking, and capped.
 */
export function requestsOf(e: SecurityEvent): number {
  const m = /\b(?:blocked|challenged|dropped|denied|rate[- ]limited)\s+(\d{1,10})\s+(?:requests|packets|connections)\b/i.exec(`${e.title}\n${e.summary}`);
  const n = m ? Number(m[1]) : 1;
  return Number.isFinite(n) && n >= 1 ? Math.min(n, MAX_REQUESTS_PER_EVENT) : 1;
}

/** The flood signs (from threats.ts) an alert shows: strong ones name a flood, weak ones a limit being hit. */
export function floodSigns(e: SecurityEvent): { strong: string[]; weak: string[] } {
  const text = [eventText(e), ...e.ruleGroups].join("\n").slice(0, 20_000);
  const hit = FLOOD_SIGNS.filter((s) => s.re.test(text));
  return { strong: hit.filter((s) => s.strong).map((s) => s.label), weak: hit.filter((s) => !s.strong).map((s) => s.label) };
}

const targetOf = (e: SecurityEvent): string | null => {
  const t = (e.asset ?? e.destinationIp ?? "").trim();
  return t ? clip(t, 200) : null;
};

const isPublicSource = (ip: string | null | undefined): ip is string => !!ip && net.isIP(ip.trim()) !== 0 && localIpFacts(ip.trim()).length === 0;

const input = z.strictObject({
  windowHours: z.number().int().min(1).max(72).default(6),
  /** Different public addresses against one target that make it a distributed attack. */
  minSources: z.number().int().min(2).max(10_000).default(20),
  /** Requests (or alerts) in the window below which a target is not called flooded on volume alone. */
  minRequests: z.number().int().min(1).max(10_000_000).default(100),
  /** How many times the usual hourly volume counts as a spike. */
  spikeFactor: z.number().min(2).max(1_000).default(5),
});

const KINDS = ["distributed", "single_source", "volume_spike", "sensor_reported"] as const;

const output = z.strictObject({
  window: z.strictObject({ from: z.string(), to: z.string() }),
  baseline: z.strictObject({ from: z.string(), to: z.string() }),
  attacks: z.array(z.strictObject({
    target: z.string(),
    kind: z.enum(KINDS),
    riskLevel,
    score: z.number().int().min(0).max(100),
    eventCount: z.number().int(),
    estimatedRequests: z.number().int(),
    sourceCount: z.number().int(),
    topSources: z.array(z.strictObject({ ip: z.string(), events: z.number().int(), requests: z.number().int() })).max(10),
    notBlockableSources: z.number().int(),
    peak: z.strictObject({ from: z.string(), to: z.string(), requests: z.number().int() }),
    baselinePerHour: z.number(),
    spikeRatio: z.number().nullable(),
    signs: z.array(z.string()).max(10),
    firstSeen: z.string(),
    lastSeen: z.string(),
    reasons: z.array(z.string()).max(12),
    eventIds: z.array(z.string()).max(50),
  })).max(20),
  /** Whether any alert in the window came from an edge or web sensor (Cloudflare, firewall, WAF, web server). */
  edgeVisibility: z.enum(["seen", "not_seen"]),
  /** True when the window held more alerts than one read returns (500): counts are then a lower bound. */
  truncated: z.boolean(),
  warnings: z.array(z.string()).max(20),
  proposedActions: z.array(proposedActionSchema).max(20),
  untrusted: untrustedSummarySchema,
  limitations: z.array(z.string()),
});

type Input = z.infer<typeof input>;
type Output = z.infer<typeof output>;
type Attack = Output["attacks"][number];

const READ_LIMIT = 500;
const round1 = (n: number) => Math.round(n * 10) / 10;

export const ddosDefense: SkillDefinition<Input, Output> = {
  name: "ddos_defense",
  agent: "Vanguard",
  title: "DDoS Defense",
  description: "Finds floods (DDoS) against a site or server: many addresses converging on one target, a jump in volume against the previous 24 hours, and sensors that report a flood or a rate limit. For each it says what will stop it at the edge — Cloudflare's Under Attack mode, a rate-limiting rule, or blocking a few addresses when only a few attack. Recommends only; a person turns the protection on.",
  version: "1.0.0",
  input,
  output,
  capabilities: ["read:security_events"],
  auditEvents: ["skill.invoke"],
  example: { windowHours: 6, minSources: 20, minRequests: 100, spikeFactor: 5 },
  limitations: [
    "It stops nothing by itself. Skills are read-only: a person turns on Cloudflare's Under Attack mode (Dashboard → Defense, with a Cloudflare response connection) or acts in Cloudflare or at the hosting provider.",
    "Argust is not in the path of the traffic. A large flood that fills the network link is stopped only by an edge service (Cloudflare or the hosting provider's DDoS protection); a server or Argust cannot absorb it.",
    "It sees only what reaches Argust as alerts. Without Cloudflare, firewall or web-server events it cannot see a network flood (SYN or UDP) at all, and says so.",
    "Request counts come from the alerts' own text (\"blocked 1234 requests\"), which a sensor or an attacker wrote; they rank targets but are not measurements.",
    "Addresses in logs can be forged, and in a distributed attack most addresses are innocent infected machines. Blocking addresses one by one does not stop a botnet.",
    "It reads at most 500 alerts per window; above that, counts are a lower bound (the answer says so).",
    "Many addresses on one target can also be a busy launch or a crawler. Check the traffic before turning on Under Attack mode, which shows every visitor a short browser check.",
  ],
  async handler(ctx, q) {
    const to = ctx.now.toISOString();
    const from = isoMinusHours(ctx.now, q.windowHours);
    const baseFrom = new Date(ctx.now.getTime() - (q.windowHours + BASELINE_HOURS) * HOUR_MS).toISOString();
    const events = await ctx.data.securityEvents({ since: from, until: to, limit: READ_LIMIT });
    const before = await ctx.data.securityEvents({ since: baseFrom, until: from, limit: READ_LIMIT });

    // The usual volume per target, per hour, over the 24 hours before the window.
    const baseline = new Map<string, number>();
    for (const e of before) {
      if (e.createdAt >= from) continue;
      const t = targetOf(e);
      if (t) baseline.set(t, (baseline.get(t) ?? 0) + requestsOf(e));
    }

    const byTarget = new Map<string, SecurityEvent[]>();
    for (const e of events) {
      const t = targetOf(e);
      if (t) byTarget.set(t, [...(byTarget.get(t) ?? []), e]);
    }

    const attacks: Attack[] = [];
    /** Targets a sensor itself reported as flooded: an edge step fits even when the score is modest. */
    const reportedFlooded = new Set<string>();
    for (const [target, list] of byTarget) {
      const sorted = [...list].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
      const requests = sorted.reduce((n, e) => n + requestsOf(e), 0);
      const perSource = new Map<string, { events: number; requests: number }>();
      let notBlockable = 0;
      const privateSeen = new Set<string>();
      for (const e of sorted) {
        const ip = e.sourceIp?.trim();
        if (!ip || net.isIP(ip) === 0) continue;
        if (!isPublicSource(ip)) { if (!privateSeen.has(ip)) { privateSeen.add(ip); notBlockable++; } continue; }
        const s = perSource.get(ip) ?? { events: 0, requests: 0 };
        s.events++; s.requests += requestsOf(e);
        perSource.set(ip, s);
      }
      const strong = new Set<string>(); const weak = new Set<string>();
      for (const e of sorted) { const s = floodSigns(e); s.strong.forEach((x) => strong.add(x)); s.weak.forEach((x) => weak.add(x)); }

      // Peak: the busiest five minutes.
      const buckets = new Map<number, number>();
      for (const e of sorted) {
        const b = Math.floor(Date.parse(e.createdAt) / BUCKET_MS) * BUCKET_MS;
        buckets.set(b, (buckets.get(b) ?? 0) + requestsOf(e));
      }
      let peakAt = 0; let peak = 0;
      for (const [b, n] of buckets) if (n > peak || (n === peak && b < peakAt)) { peak = n; peakAt = b; }
      const baselinePerHour = (baseline.get(target) ?? 0) / BASELINE_HOURS;
      const peakPerHour = peak * (HOUR_MS / BUCKET_MS);
      const spikeRatio = baselinePerHour > 0 ? round1(peakPerHour / baselinePerHour) : null;

      const sources = perSource.size;
      const busy = requests >= q.minRequests;
      // Many addresses on one target only make a flood with volume or a sensor saying so (not a handful of probes each).
      const distributed = sources >= q.minSources && (busy || strong.size > 0 || weak.size > 0);
      const spike = busy && (spikeRatio === null ? true : spikeRatio >= q.spikeFactor);
      // One address alone needs ten times the volume before it is called a flood rather than, say, password guessing.
      const spikeCounts = spike && (sources >= 2 || weak.size > 0 || requests >= 10 * q.minRequests);
      if (!(distributed || strong.size > 0 || spikeCounts || (weak.size > 0 && busy))) continue;

      if (strong.size) reportedFlooded.add(target);
      const ranked = [...perSource.entries()].sort((a, b) => b[1].requests - a[1].requests || b[1].events - a[1].events);
      const topShare = ranked.length && requests > 0 ? ranked[0]![1].requests / requests : 0;
      const kind: Attack["kind"] = distributed ? "distributed" : topShare >= 0.5 && busy ? "single_source" : strong.size || weak.size ? "sensor_reported" : "volume_spike";

      const worst: number = Math.max(...sorted.map((e) => SEVERITY_POINTS[e.severity]));
      let score = Math.round(worst / 3);
      if (distributed) score += 35;
      if (strong.size) score += 30; else if (weak.size) score += 10;
      if (spikeCounts) score += spikeRatio !== null && spikeRatio >= 3 * q.spikeFactor ? 30 : 20;
      if (requests >= 10 * q.minRequests) score += 10;
      score = Math.min(100, score);

      const reasons = [
        `${requests.toLocaleString("en")} ${requests === 1 ? "request" : "requests"} in ${sorted.length} ${sorted.length === 1 ? "alert" : "alerts"} against ${target} in ${q.windowHours} h.`,
        ...(distributed ? [`${sources} different public addresses: a distributed attack. Blocking them one by one will not stop it.`] : []),
        ...(sources > 0 && !distributed ? [`${sources} public ${sources === 1 ? "address" : "addresses"} send the traffic${kind === "single_source" ? `; the busiest sends ${Math.round(topShare * 100)}% of it` : ""}.`] : []),
        ...(spikeRatio !== null && spikeCounts ? [`The busiest five minutes ran at ${spikeRatio}× the usual hourly volume of the previous 24 hours.`] : []),
        ...(spikeRatio === null && busy ? ["Nothing reached Argust for this target in the previous 24 hours: all of this traffic is new."] : []),
        ...[...strong].map((s) => `A sensor reports it: ${s.toLowerCase()}.`),
        ...[...weak].map((s) => `A sensor reports: ${s.toLowerCase()}.`),
        ...(notBlockable ? [`${notBlockable} private or reserved ${notBlockable === 1 ? "address" : "addresses"} also appear; those are never blocked.`] : []),
      ];

      attacks.push({
        target, kind, riskLevel: levelOf(score), score,
        eventCount: sorted.length, estimatedRequests: Math.min(requests, Number.MAX_SAFE_INTEGER), sourceCount: sources,
        topSources: ranked.slice(0, 10).map(([ip, s]) => ({ ip: clip(ip, 100), events: s.events, requests: s.requests })),
        notBlockableSources: notBlockable,
        peak: { from: new Date(peakAt).toISOString(), to: new Date(peakAt + BUCKET_MS).toISOString(), requests: peak },
        baselinePerHour: round1(baselinePerHour), spikeRatio,
        signs: [...strong, ...weak].slice(0, 10),
        firstSeen: sorted[0]!.createdAt, lastSeen: sorted[sorted.length - 1]!.createdAt,
        reasons: reasons.slice(0, 12), eventIds: sorted.map((e) => e.id).slice(0, 50),
      });
    }
    attacks.sort((a, b) => b.score - a.score || b.estimatedRequests - a.estimatedRequests);

    const edgeSeen = events.some((e) => EDGE_SOURCE.test(e.source) || THREAT_SOURCES.ddos.re.test(`${e.source}\n${e.title}`));
    const truncated = events.length >= READ_LIMIT;
    const warnings: string[] = [];
    if (truncated) warnings.push(`More than ${READ_LIMIT} alerts arrived in the window; only the first ${READ_LIMIT} were read, so the counts are a lower bound. Shorten windowHours to look closer.`);
    if (!edgeSeen) warnings.push(`No alert from Cloudflare, a firewall, a WAF or a web server arrived in the window: a network flood would be invisible here. ${THREAT_SOURCES.ddos.connect}`);
    if (attacks.some((a) => a.kind === "distributed")) warnings.push("A distributed attack is stopped at the edge, not by blocking addresses: Under Attack mode or a rate-limiting rule at Cloudflare, or the hosting provider's DDoS protection.");

    // What would help, for the most serious targets. Nothing here is done; each step is for a person.
    const top = attacks.slice(0, 3);
    const involved = new Set(top.flatMap((a) => a.eventIds));
    const assembly = assemblyOf(events.filter((e) => involved.has(e.id)));
    const proposedActions: Output["proposedActions"] = [];
    const needsEdge = top.filter((a) => a.kind === "distributed" || a.score >= 50 || reportedFlooded.has(a.target));
    if (needsEdge.length) {
      const names = needsEdge.map((a) => a.target).join(", ");
      proposedActions.push(propose(assembly, {
        action: "edge_under_attack_mode", humanOnly: true, permission: null, destructive: false,
        description: `Turn on Cloudflare's Under Attack mode for the site in front of ${clip(names, 300)} (Dashboard → Defense → Cloudflare, with a Cloudflare response connection; or in Cloudflare: Security → Settings). Every visitor gets a short browser check, which stops most automated floods. Turn it off again when the traffic is back to normal — it stays on until someone does.`,
      }));
      proposedActions.push(propose(assembly, {
        action: "edge_rate_limit_rule", humanOnly: true, permission: null, destructive: false,
        description: `Add a rate-limiting rule in Cloudflare (Security → WAF → Rate limiting rules) for ${clip(names, 300)}: for example, block an address that sends more than 50 requests in 10 seconds, then loosen it if real visitors are stopped.`,
      }));
      if (!edgeSeen) {
        proposedActions.push(propose(assembly, {
          action: "ask_hosting_provider", humanOnly: true, permission: null, destructive: false,
          description: "If the site is not behind Cloudflare or a similar service, ask your hosting provider to turn on DDoS protection now and move the site behind an edge service: a server cannot absorb a large flood on its own.",
        }));
      }
    }
    for (const a of top.filter((x) => x.kind !== "distributed")) {
      for (const s of a.topSources.slice(0, 5)) {
        if (proposedActions.length >= 20) break;
        proposedActions.push(propose(assembly, {
          action: "block_source_ip", humanOnly: true, permission: null, destructive: false,
          description: `Block ${s.ip} for a limited time (Dashboard → Defense). Evidence: ${s.requests.toLocaleString("en")} requests against ${a.target}. Check it is not a partner, a monitoring service or your own address first.`,
        }));
      }
    }

    return {
      window: { from, to },
      baseline: { from: baseFrom, to: from },
      attacks: attacks.slice(0, 20),
      edgeVisibility: edgeSeen ? "seen" : "not_seen",
      truncated,
      warnings: warnings.slice(0, 20),
      proposedActions: proposedActions.slice(0, 20),
      untrusted: ctx.untrusted(),
      limitations: [...ddosDefense.limitations],
    };
  },
};
