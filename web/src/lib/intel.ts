// Builds the command-center picture from triage jobs: which hosts are
// involved, which outside indicators they touched, how hosts reach each other,
// and where (by threat intel) the outside IPs are.  Nothing here is invented:
// a link exists only when an alert names both ends.

import type { Job } from "./types";
import { SEVERITY_ORDER, severityOf, type Severity } from "./format";

export type NodeKind = "host" | "external";

export interface IntelNode {
  id: string;
  label: string;
  kind: NodeKind;
  severity: Severity | null;
  jobIds: string[];
  detail: string; // what it is: "host", "domain", "public IP", ...
  country?: string; // ISO alpha-2, from AbuseIPDB
}

export interface IntelEdge {
  from: string;
  to: string;
  kind: "contact" | "lateral" | "network";
  severity: Severity | null;
  jobIds: string[];
}

export interface Picture {
  nodes: IntelNode[];
  edges: IntelEdge[];
  unlocated: IntelNode[]; // outside indicators with no country (intel offline or not an IP)
}

const PRIVATE_V4 = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const DOMAIN = /^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,24}$/i;
const INTERNAL_SUFFIX = /\.(local|lan|corp|internal|intra|home|localdomain)$/i;

function worse(a: Severity | null, b: Severity | null): Severity | null {
  if (!a) return b;
  if (!b) return a;
  return SEVERITY_ORDER.indexOf(a) <= SEVERITY_ORDER.indexOf(b) ? a : b;
}

function hostName(raw: Record<string, unknown>): string | null {
  for (const k of ["computer", "Computer", "Hostname", "hostname", "host", "agent_name", "workstation"]) {
    const v = raw[k];
    if (typeof v === "string" && v.trim()) return v.split(".")[0].toUpperCase();
  }
  const agent = raw["agent"] as Record<string, unknown> | undefined;
  if (agent && typeof agent.name === "string") return agent.name.split(".")[0].toUpperCase();
  return null;
}

/** Windows domains named in accounts (CORP\\jsmith -> "corp"): the organisation's own. */
function ownDomains(raw: Record<string, unknown>): Set<string> {
  const out = new Set<string>();
  for (const [k, v] of Object.entries(raw)) {
    // Account fields only: paths like Microsoft\\Windows must not count.
    if (typeof v !== "string" || !/user|account|domain/i.test(k)) continue;
    for (const m of v.matchAll(/\b([A-Za-z][A-Za-z0-9-]{1,14})\\[A-Za-z0-9._$-]+/g)) {
      const d = m[1].toLowerCase();
      if (d !== "authority") out.add(d); // NT AUTHORITY\\SYSTEM is not a domain
    }
  }
  return out;
}

/** Outside indicator from an IOC value, or null if it is internal / not network-shaped. */
function externalOf(value: string, own: Set<string> = new Set()): { id: string; detail: string } | null {
  let v = value.trim();
  if (!v) return null;
  const url = v.match(/^[a-z]+:\/\/([^/:?#]+)/i);
  if (url) v = url[1];
  const email = v.match(/^[^@\s]+@([^@\s]+)$/);
  if (email) v = email[1];
  if (IPV4.test(v)) return PRIVATE_V4.test(v) ? null : { id: v, detail: "public IP" };
  if (own.has(v.toLowerCase().split(".")[0])) return null; // corp.com for CORP\\ users
  if (DOMAIN.test(v) && !INTERNAL_SUFFIX.test(v) && !/\.(exe|dll|ps1|bat|sct|hta|xlsm|docm|zip|lockbit|dmp)$/i.test(v)) {
    return { id: v.toLowerCase(), detail: url ? "URL host" : email ? "mail domain" : "domain" };
  }
  return null;
}

/** Hosts an alert's command line reaches remotely: \\HOST, /node:HOST, -ComputerName HOST. */
function lateralTargets(raw: Record<string, unknown>): string[] {
  const text = ["command_line", "CommandLine", "commandLine", "child_command_line"]
    .map((k) => raw[k])
    .filter((v): v is string => typeof v === "string")
    .join(" ");
  const out = new Set<string>();
  for (const m of text.matchAll(/\\\\([A-Za-z0-9][A-Za-z0-9.-]{1,62})\\?/g)) out.add(m[1]);
  for (const m of text.matchAll(/\/node:"?([A-Za-z0-9][A-Za-z0-9.-]{1,62})/gi)) out.add(m[1]);
  for (const m of text.matchAll(/-ComputerName\s+"?([A-Za-z0-9][A-Za-z0-9.-]{1,62})/gi)) out.add(m[1]);
  return [...out].filter((h) => !IPV4.test(h) || PRIVATE_V4.test(h)).map((h) => h.split(".")[0].toUpperCase());
}

export function buildPicture(jobs: Job[]): Picture {
  const nodes = new Map<string, IntelNode>();
  const edges = new Map<string, IntelEdge>();

  const node = (id: string, kind: NodeKind, detail: string, sev: Severity | null, jobId: string) => {
    const n = nodes.get(id) ?? { id, label: id, kind, severity: null, jobIds: [], detail };
    n.severity = worse(n.severity, sev);
    if (!n.jobIds.includes(jobId)) n.jobIds.push(jobId);
    nodes.set(id, n);
    return n;
  };
  const edge = (from: string, to: string, kind: IntelEdge["kind"], sev: Severity | null, jobId: string) => {
    if (from === to) return;
    const key = `${from}|${to}|${kind}`;
    const e = edges.get(key) ?? { from, to, kind, severity: null, jobIds: [] };
    e.severity = worse(e.severity, sev);
    if (!e.jobIds.includes(jobId)) e.jobIds.push(jobId);
    edges.set(key, e);
  };

  for (const job of jobs) {
    const raw = (job.raw_log ?? {}) as Record<string, unknown>;
    const report = job.triage_report;
    const sev = severityOf(report?.severity);
    const src = typeof raw.src_ip === "string" ? raw.src_ip : null;
    const dst = typeof raw.dst_ip === "string" ? raw.dst_ip : null;
    const host = hostName(raw) ?? (src && PRIVATE_V4.test(src) ? src : null) ?? job.alert_id;
    node(host, "host", "host", sev, job.job_id);

    // Internal network flows between hosts named by IP.
    for (const ip of [src, dst]) {
      if (ip && PRIVATE_V4.test(ip) && ip !== host) {
        node(ip, "host", "internal IP", sev, job.job_id);
        edge(ip === src ? ip : host, ip === src ? host : ip, "network", sev, job.job_id);
      }
    }
    for (const target of lateralTargets(raw)) {
      node(target, "host", "host (remote target)", sev, job.job_id);
      edge(host, target, "lateral", sev, job.job_id);
    }

    const countries = new Map<string, string>();
    for (const a of job.enrichment?.abuseipdb ?? report?.enrichment?.abuseipdb ?? []) {
      if (a.country_code && !a.offline) countries.set(a.ioc_value, a.country_code.toUpperCase());
    }
    const iocs = job.iocs?.iocs ?? report?.iocs?.iocs ?? [];
    const values = new Set<string>(iocs.map((i) => i.value));
    for (const ip of [src, dst]) if (ip) values.add(ip);
    const own = ownDomains(raw);
    for (const v of values) {
      const ext = externalOf(v, own);
      if (!ext) continue;
      const n = node(ext.id, "external", ext.detail, sev, job.job_id);
      if (countries.has(ext.id)) n.country = countries.get(ext.id);
      edge(host, ext.id, "contact", sev, job.job_id);
    }
  }

  const all = [...nodes.values()];
  return {
    nodes: all,
    edges: [...edges.values()],
    unlocated: all.filter((n) => n.kind === "external" && !n.country),
  };
}

// --- countries -------------------------------------------------------------
// world-atlas names some countries in short form; Intl.DisplayNames gives the
// English name for an ISO code.  These bridge the two.
const ATLAS_NAME: Record<string, string> = {
  US: "United States of America",
  CD: "Dem. Rep. Congo",
  CF: "Central African Rep.",
  SS: "S. Sudan",
  DO: "Dominican Rep.",
  GQ: "Eq. Guinea",
  BA: "Bosnia and Herz.",
  SB: "Solomon Is.",
  SZ: "eSwatini",
  CI: "Côte d'Ivoire",
  CZ: "Czechia",
  MK: "Macedonia",
  KR: "South Korea",
  KP: "North Korea",
  RU: "Russia",
  IR: "Iran",
  SY: "Syria",
  LA: "Laos",
  VN: "Vietnam",
  BO: "Bolivia",
  VE: "Venezuela",
  TZ: "Tanzania",
  MD: "Moldova",
  TW: "Taiwan",
  PS: "Palestine",
  FK: "Falkland Is.",
  EH: "W. Sahara",
  TL: "Timor-Leste",
  BN: "Brunei",
};

export function countryName(code: string): string {
  if (ATLAS_NAME[code]) return ATLAS_NAME[code];
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(code) ?? code;
  } catch {
    return code;
  }
}
