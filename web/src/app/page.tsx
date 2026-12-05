"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { fetchJobs } from "@/lib/api";
import type { Job, JobListResponse } from "@/lib/types";
import SeverityBadge from "@/components/SeverityBadge";
import StatusBadge from "@/components/StatusBadge";
import {
  DECISIONS,
  SEVERITY_META,
  SEVERITY_ORDER,
  decisionLabel,
  formatTime,
  isRunning,
  severityOf,
  stageLabel,
} from "@/lib/format";

const PAGE_SIZE = 25;

const VIEWS = [
  { value: "", label: "All" },
  { value: "READY_FOR_ANALYST", label: "Ready for review" },
  { value: "FAILED_VERIFICATION", label: "Failed verification" },
  { value: "FAILED", label: "Pipeline errors" },
];

export default function QueuePage() {
  const [data, setData] = useState<JobListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  const [decision, setDecision] = useState("");
  const [offset, setOffset] = useState(0);

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    setError(null);
    try {
      setData(
        await fetchJobs({
          status: status || undefined,
          analyst_decision: decision || undefined,
          limit: PAGE_SIZE,
          offset,
        }),
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, [status, decision, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  // Keep the queue current: fast while jobs are running, slow otherwise,
  // and not at all while the tab is hidden.
  const anyRunning = (data?.jobs ?? []).some((j) => isRunning(j.status));
  useEffect(() => {
    const t = setInterval(() => {
      if (document.visibilityState === "visible") void load(true);
    }, anyRunning ? 2000 : 15000);
    return () => clearInterval(t);
  }, [load, anyRunning]);

  const jobs = useMemo(() => {
    const rank = (j: Job) => {
      const s = severityOf(j.triage_report?.severity);
      return s ? SEVERITY_ORDER.indexOf(s) : SEVERITY_ORDER.length;
    };
    // Running first, then undecided, then most severe, then newest.
    return [...(data?.jobs ?? [])].sort(
      (a, b) =>
        Number(!isRunning(a.status)) - Number(!isRunning(b.status)) ||
        Number(!!a.analyst_decision) - Number(!!b.analyst_decision) ||
        rank(a) - rank(b) ||
        b.created_at - a.created_at,
    );
  }, [data]);

  const undecided = jobs.filter((j) => !j.analyst_decision && !isRunning(j.status)).length;
  const runningCount = jobs.filter((j) => isRunning(j.status)).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-ink">Triage queue</h1>
          <p className="mt-1 text-sm text-ink-soft">
            {data
              ? `${undecided} of ${data.total} alert${data.total === 1 ? "" : "s"} waiting for a decision` +
                (runningCount ? `, ${runningCount} still running` : "")
              : "Loading alerts"}
          </p>
        </div>
        <Link
          href="/submit"
          className="rounded-md bg-ink px-3.5 py-2 text-sm font-medium text-white hover:bg-ink/90"
        >
          Submit alert
        </Link>
      </div>

      {jobs.length > 0 && <SeverityStrip jobs={jobs} />}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div role="tablist" aria-label="Filter by status" className="flex flex-wrap gap-1 rounded-lg border border-rule bg-surface p-1">
          {VIEWS.map((v) => (
            <button
              key={v.value}
              role="tab"
              aria-selected={status === v.value}
              type="button"
              onClick={() => {
                setStatus(v.value);
                setOffset(0);
              }}
              className={`rounded-md px-3 py-1 text-sm ${
                status === v.value ? "bg-ink font-medium text-white" : "text-ink-soft hover:text-ink"
              }`}
            >
              {v.label}
            </button>
          ))}
        </div>
        <label className="flex items-center gap-2 text-sm text-ink-soft">
          Decision
          <select
            value={decision}
            onChange={(e) => {
              setDecision(e.target.value);
              setOffset(0);
            }}
            className="rounded-md border border-rule bg-surface px-2.5 py-1.5 text-sm text-ink"
          >
            <option value="">Any</option>
            {DECISIONS.map((d) => (
              <option key={d.value} value={d.value}>
                {d.done}
              </option>
            ))}
          </select>
        </label>
      </div>

      {error && (
        <div className="rounded-lg border border-failed/40 bg-failed-tint p-4 text-sm text-failed">
          Could not reach the AEGIS-T API. Check that it is running on port 8000. ({error})
        </div>
      )}

      {loading && !data && <p className="py-10 text-sm text-ink-soft">Loading alerts</p>}

      {data && jobs.length === 0 && !error && (
        <div className="rounded-lg border border-dashed border-rule bg-surface p-10 text-center">
          <p className="text-sm font-medium text-ink">No alerts match this view</p>
          <p className="mt-1 text-sm text-ink-soft">
            Submit an alert to run it through the pipeline, or send one to POST /triage or the Wazuh webhook.
          </p>
        </div>
      )}

      {jobs.length > 0 && (
        <ul className="overflow-hidden rounded-lg border border-rule bg-surface">
          {jobs.map((job) => (
            <QueueRow key={job.job_id} job={job} />
          ))}
        </ul>
      )}

      {data && data.total > PAGE_SIZE && (
        <div className="flex items-center justify-between text-sm text-ink-soft">
          <span>
            {offset + 1} to {Math.min(offset + PAGE_SIZE, data.total)} of {data.total}
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              className="rounded-md border border-rule bg-surface px-3 py-1.5 disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= data.total}
              onClick={() => setOffset(offset + PAGE_SIZE)}
              className="rounded-md border border-rule bg-surface px-3 py-1.5 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function SeverityStrip({ jobs }: { jobs: Job[] }) {
  const counts = SEVERITY_ORDER.map((s) => ({
    sev: s,
    n: jobs.filter((j) => !j.analyst_decision && severityOf(j.triage_report?.severity) === s).length,
  })).filter((c) => c.n > 0);
  const total = counts.reduce((a, c) => a + c.n, 0);
  if (!total) return null;
  return (
    <div className="rounded-lg border border-rule bg-surface px-4 py-3">
      <div className="flex h-2 overflow-hidden rounded-full" role="img" aria-label="Undecided alerts by severity">
        {counts.map((c) => (
          <span key={c.sev} style={{ width: `${(c.n / total) * 100}%`, background: SEVERITY_META[c.sev].fill }} />
        ))}
      </div>
      <ul className="mt-2.5 flex flex-wrap gap-x-6 gap-y-1">
        {counts.map((c) => (
          <li key={c.sev} className="flex items-center gap-2 text-sm">
            <SeverityBadge severity={c.sev} />
            <span className="tabular-nums text-ink-soft">{c.n}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function QueueRow({ job }: { job: Job }) {
  const router = useRouter();
  const report = job.triage_report;
  const sev = severityOf(report?.severity);
  const techniques = report?.mitre_techniques ?? [];
  const decided = decisionLabel(job.analyst_decision);
  const running = isRunning(job.status);

  return (
    <li
      onClick={() => router.push(`/jobs/${job.job_id}`)}
      className={`group relative grid cursor-pointer grid-cols-1 gap-x-6 gap-y-1 border-b border-rule-soft py-3.5 pl-6 pr-4 last:border-b-0 hover:bg-paper md:grid-cols-[7rem_minmax(0,1fr)_12rem_8.5rem] ${
        decided ? "opacity-70" : ""
      }`}
    >
      <span className={`absolute inset-y-0 left-0 w-1 ${sev ? SEVERITY_META[sev].bar : "bg-rule"}`} aria-hidden />
      <div className="pt-0.5">
        {running ? (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink-soft">
            <span className="relative flex h-2 w-2" aria-hidden>
              <span className="absolute inset-0 animate-ping rounded-full bg-marker-strong motion-reduce:animate-none" />
              <span className="relative h-2 w-2 rounded-full bg-marker-edge" />
            </span>
            Running
          </span>
        ) : (
          <SeverityBadge severity={report?.severity} />
        )}
      </div>
      <div className="min-w-0">
        <Link
          href={`/jobs/${job.job_id}`}
          onClick={(e) => e.stopPropagation()}
          className="font-mono text-[0.8125rem] font-semibold text-ink"
        >
          {job.alert_id}
        </Link>
        <p className="mt-0.5 line-clamp-2 text-sm text-ink-soft">
          {running ? `${stageLabel(job.stage)}…` : report?.summary ?? job.error_message ?? "No report"}
        </p>
      </div>
      <div className="min-w-0 text-xs text-ink-soft">
        {running ? null : techniques.length > 0 ? (
          <p className="truncate font-mono" title={techniques.map((t) => `${t.technique_id} ${t.technique_name}`).join("\n")}>
            {techniques
              .slice(0, 3)
              .map((t) => t.technique_id)
              .join("  ")}
            {techniques.length > 3 && <span className="font-sans"> +{techniques.length - 3}</span>}
          </p>
        ) : (
          <p className="text-ink-faint">No techniques</p>
        )}
        {(job.status === "FAILED" || job.status === "FAILED_VERIFICATION") && (
          <p className="mt-1">
            <StatusBadge status={job.status} />
          </p>
        )}
      </div>
      <div className="text-xs md:text-right">
        <p className={decided ? "font-medium text-ink" : "text-ink-faint"}>
          {decided ?? (running ? "" : "Awaiting decision")}
        </p>
        <p className="mt-1 text-ink-faint">{formatTime(job.created_at)}</p>
      </div>
    </li>
  );
}
