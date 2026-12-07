"use client";

import type { Job } from "@/lib/types";

// What actually happens to an alert, in order, and where each alert is now.
const STAGES = [
  { key: "ingest", label: "Ingest", what: "Alert arrives by API or signed Wazuh webhook; queued", tag: "API / WEBHOOK" },
  { key: "sanitize", label: "Sanitize", what: "Markup, control characters and encoded tricks stripped before any model reads it", tag: "NO MODEL" },
  { key: "extracting_iocs", label: "Indicators", what: "Fast model pulls IPs, domains, hashes, paths and users", tag: "MODEL 1" },
  { key: "enriching", label: "Threat intel", what: "VirusTotal and AbuseIPDB reputation for each indicator", tag: "LOOKUPS" },
  { key: "triaging", label: "Analysis", what: "Verdict, ATT&CK techniques, cited evidence, a Sigma rule", tag: "MODEL 2" },
  { key: "verifying", label: "Verifier gate", what: "Every citation and IOC must exist in the alert; rule must load in pySigma", tag: "DETERMINISTIC" },
  { key: "analyst", label: "Analyst", what: "A person decides. A model verdict never closes an alert", tag: "HUMAN" },
] as const;

function stageOf(job: Job): string {
  if (job.status === "QUEUED" || job.stage === "queued") return "ingest";
  if (job.status === "PROCESSING" || job.status === "PENDING_VERIFICATION") {
    return job.stage && STAGES.some((s) => s.key === job.stage) ? job.stage : "extracting_iocs";
  }
  if (job.status === "FAILED_VERIFICATION") return "verifying";
  if (job.status === "FAILED") return job.stage ?? "triaging";
  return "analyst";
}

interface Props {
  jobs: Job[];
  selected?: Job | null;
}

export default function PipelineFlow({ jobs, selected }: Props) {
  const running = jobs.filter((j) => ["QUEUED", "PROCESSING", "PENDING_VERIFICATION"].includes(j.status));
  const at = (key: string) => running.filter((j) => stageOf(j) === key).length;
  const passed = jobs.filter((j) => j.status === "READY_FOR_ANALYST").length;
  const blocked = jobs.filter((j) => j.status === "FAILED_VERIFICATION").length;
  const errors = jobs.filter((j) => j.status === "FAILED").length;
  const awaiting = jobs.filter((j) => j.status === "READY_FOR_ANALYST" && !j.analyst_decision).length;
  const decided = jobs.filter((j) => j.analyst_decision).length;
  const selIdx = selected ? STAGES.findIndex((s) => s.key === stageOf(selected)) : -1;
  const selFailed = selected && ["FAILED", "FAILED_VERIFICATION"].includes(selected.status);

  return (
    <ol className="grid grid-cols-2 gap-px overflow-hidden rounded-md bg-rule sm:grid-cols-4 lg:grid-cols-7" aria-label="How an alert moves through Wardvane">
      {STAGES.map((s, i) => {
        const live = s.key === "verifying" ? at(s.key) : s.key === "analyst" ? 0 : at(s.key);
        const lit = selIdx >= 0 ? i <= selIdx : live > 0;
        const failedHere = selFailed && i === selIdx;
        return (
          <li key={s.key} className={`relative bg-surface p-3 ${lit ? "bg-raised" : ""}`}>
            {i < STAGES.length - 1 && (
              <svg className="absolute right-0 top-5 z-10 hidden h-2 w-6 translate-x-1/2 lg:block" viewBox="0 0 24 8" aria-hidden>
                <line x1="0" y1="4" x2="24" y2="4" stroke={lit ? "#22D3EE" : "#1B2A3D"} strokeWidth="2" className={running.length ? "hud-flow" : undefined} />
              </svg>
            )}
            <div className="flex items-center gap-2">
              <span
                className={`flex h-5 w-5 items-center justify-center rounded-sm font-mono text-[10px] ${
                  failedHere ? "bg-failed text-paper" : lit ? "bg-hud text-paper shadow-[0_0_10px_#22D3EE]" : "border border-rule text-ink-faint"
                }`}
              >
                {i + 1}
              </span>
              <span className={`text-sm font-semibold ${lit ? "text-ink" : "text-ink-soft"}`}>{s.label}</span>
            </div>
            <p className="mt-1 font-mono text-[9.5px] tracking-[0.12em] text-hud-dim">{s.tag}</p>
            <p className="mt-1.5 text-xs leading-[1.1rem] text-ink-faint">{s.what}</p>
            <p className="mt-2 font-mono text-[11px] text-ink-soft">
              {s.key === "verifying" ? (
                <>
                  <span className="text-verified">{passed} passed</span> · <span className="text-failed">{blocked} blocked</span>
                  {errors > 0 && <> · {errors} errors</>}
                </>
              ) : s.key === "analyst" ? (
                <>
                  <span className="text-hud-glow">{awaiting} waiting</span> · {decided} decided
                </>
              ) : live > 0 ? (
                <span className="hud-blink text-hud-glow">● {live} in progress</span>
              ) : (
                <span className="text-ink-faint">idle</span>
              )}
            </p>
          </li>
        );
      })}
    </ol>
  );
}
