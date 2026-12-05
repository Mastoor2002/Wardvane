// Display vocabulary shared by the queue and the report pages.

export type Severity = "critical" | "high" | "medium" | "low" | "informational";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "informational"];

export const SEVERITY_META: Record<Severity, { label: string; bar: string; text: string; fill: string }> = {
  critical:      { label: "Critical", bar: "bg-sev-critical", text: "text-sev-critical", fill: "#B42318" },
  high:          { label: "High",     bar: "bg-sev-high",     text: "text-sev-high",     fill: "#C4320A" },
  medium:        { label: "Medium",   bar: "bg-sev-medium",   text: "text-sev-medium",   fill: "#B54708" },
  low:           { label: "Low",      bar: "bg-sev-low",      text: "text-sev-low",      fill: "#1570EF" },
  informational: { label: "Info",     bar: "bg-sev-info",     text: "text-sev-info",     fill: "#98A2B3" },
};

export function severityOf(value?: string | null): Severity | null {
  const v = (value ?? "").toLowerCase();
  return (SEVERITY_ORDER as string[]).includes(v) ? (v as Severity) : null;
}

export const STATUS_LABEL: Record<string, string> = {
  QUEUED: "Queued",
  PROCESSING: "Processing",
  PENDING_VERIFICATION: "Checking evidence",
  READY_FOR_ANALYST: "Ready for review",
  FAILED_VERIFICATION: "Failed verification",
  FAILED: "Pipeline error",
};

// Button text and the resulting state use the same verb.
export const DECISIONS = [
  { value: "APPROVE_SIGMA", action: "Approve rule", done: "Rule approved" },
  { value: "ESCALATE", action: "Escalate", done: "Escalated" },
  { value: "MARK_FALSE_POSITIVE", action: "Mark false positive", done: "False positive" },
  { value: "CLOSE", action: "Close alert", done: "Closed" },
] as const;

export function decisionLabel(value?: string | null): string | null {
  if (!value) return null;
  return DECISIONS.find((d) => d.value === value)?.done ?? value;
}

export const KILL_CHAIN = [
  "Reconnaissance",
  "Weaponization",
  "Delivery",
  "Exploitation",
  "Installation",
  "Command and Control",
  "Actions on Objectives",
];

export const KILL_CHAIN_SHORT = ["Recon", "Weaponize", "Delivery", "Exploit", "Install", "C2", "Actions"];

export function killChainIndex(stage?: string | null): number {
  const s = (stage ?? "").toLowerCase().replace(/[^a-z]/g, "");
  if (!s || s === "none" || s === "na" || s === "notapplicable") return -1;
  return KILL_CHAIN.findIndex((k) => {
    const key = k.toLowerCase().replace(/[^a-z]/g, "");
    return s.includes(key) || key.includes(s) || (key === "commandandcontrol" && s.includes("c2"));
  });
}

export function formatTime(unixSeconds?: number): string {
  if (!unixSeconds) return "";
  return new Date(unixSeconds * 1000).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "numeric", minute: "2-digit",
  });
}

export function formatSeconds(ms?: number): string {
  if (ms == null) return "";
  return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`;
}

// Live pipeline steps reported by the API while a job runs in the background.
export const PIPELINE_STEPS = [
  { key: "queued", label: "Queued", detail: "Waiting for a free worker" },
  { key: "extracting_iocs", label: "Extracting indicators", detail: "Fast model pulls IPs, hashes, paths and users from the alert" },
  { key: "enriching", label: "Checking threat intel", detail: "VirusTotal and AbuseIPDB lookups" },
  { key: "triaging", label: "Analyzing the alert", detail: "Verdict, ATT&CK mapping, evidence and a Sigma rule" },
  { key: "verifying", label: "Verifying evidence", detail: "Citations checked against the raw alert, rule checked with pySigma" },
] as const;

export const TERMINAL_STATUSES = new Set(["READY_FOR_ANALYST", "FAILED_VERIFICATION", "FAILED"]);

export function isRunning(status: string): boolean {
  return !TERMINAL_STATUSES.has(status);
}

export function stageLabel(stage?: string | null): string {
  return PIPELINE_STEPS.find((s) => s.key === stage)?.label ?? "Processing";
}
