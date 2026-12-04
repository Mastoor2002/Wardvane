"use client";

import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { fetchJobs } from "@/lib/api";
import type { Job, JobListResponse } from "@/lib/types";
import StatusBadge from "@/components/StatusBadge";
import SeverityBadge from "@/components/SeverityBadge";
import MitreBadge from "@/components/MitreBadge";

const STATUS_OPTIONS = [
  "",
  "QUEUED",
  "PROCESSING",
  "READY_FOR_ANALYST",
  "FAILED_VERIFICATION",
  "FAILED",
];

const DECISION_OPTIONS = [
  "",
  "APPROVE_SIGMA",
  "ESCALATE",
  "MARK_FALSE_POSITIVE",
  "CLOSE",
];

const PAGE_SIZE = 25;

export default function DashboardPage() {
  const [data, setData] = useState<JobListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("");
  const [offset, setOffset] = useState(0);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await fetchJobs({
        status: statusFilter || undefined,
        analyst_decision: decisionFilter || undefined,
        limit: PAGE_SIZE,
        offset,
      });
      setData(result);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, [statusFilter, decisionFilter, offset]);

  useEffect(() => { void load(); }, [load]);

  const handleFilterChange = () => { setOffset(0); void load(); };

  const totalPages = data ? Math.ceil(data.total / PAGE_SIZE) : 0;
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;

  return (
    <div className="space-y-6">
      {/* Header row */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Triage Job Queue</h1>
          {data && (
            <p className="text-sm text-slate-400 mt-0.5">
              {data.total} job{data.total !== 1 ? "s" : ""} total
            </p>
          )}
        </div>
        <button
          onClick={() => void load()}
          className="rounded border border-slate-600 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800 transition-colors"
        >
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3">
        <select
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value); setOffset(0); }}
          className="rounded border border-slate-700 bg-slate-800 px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-blue-500"
        >
          <option value="">All statuses</option>
          {STATUS_OPTIONS.filter(Boolean).map((s) => (
            <option key={s} value={s}>{s.replace(/_/g, " ")}</option>
          ))}
        </select>
        <select
          value={decisionFilter}
          onChange={(e) => { setDecisionFilter(e.target.value); setOffset(0); }}
          className="rounded border border-slate-700 bg-slate-800 px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-blue-500"
        >
          <option value="">All decisions</option>
          {DECISION_OPTIONS.filter(Boolean).map((d) => (
            <option key={d} value={d}>{d.replace(/_/g, " ")}</option>
          ))}
        </select>
      </div>

      {/* Content */}
      {loading && (
        <div className="flex items-center gap-2 text-slate-400 text-sm py-8">
          <div className="w-4 h-4 border-2 border-slate-500 border-t-blue-400 rounded-full animate-spin" />
          Loading jobs…
        </div>
      )}

      {error && (
        <div className="rounded border border-red-800 bg-red-950 p-4 text-sm text-red-300">
          Could not load jobs: {error}
        </div>
      )}

      {!loading && !error && data && (
        <>
          {data.jobs.length === 0 ? (
            <div className="rounded border border-slate-700 bg-slate-900 p-8 text-center text-slate-500 text-sm">
              No jobs found. Submit an alert via POST /triage or POST /webhook/wazuh.
            </div>
          ) : (
            <div className="overflow-x-auto rounded border border-slate-700">
              <table className="min-w-full text-sm">
                <thead className="bg-slate-800 text-xs text-slate-400 uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-3 text-left">Alert ID</th>
                    <th className="px-4 py-3 text-left">Status</th>
                    <th className="px-4 py-3 text-left">Severity</th>
                    <th className="px-4 py-3 text-left">MITRE Techniques</th>
                    <th className="px-4 py-3 text-left">Latency</th>
                    <th className="px-4 py-3 text-left">Decision</th>
                    <th className="px-4 py-3 text-left">Created</th>
                    <th className="px-4 py-3 text-left"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 bg-slate-900">
                  {data.jobs.map((job) => (
                    <JobRow key={job.job_id} job={job} />
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Pagination */}
          {totalPages > 1 && (
            <div className="flex items-center justify-between text-sm">
              <span className="text-slate-500">
                Page {currentPage} of {totalPages}
              </span>
              <div className="flex gap-2">
                <button
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                  disabled={offset === 0}
                  className="rounded border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                >
                  Previous
                </button>
                <button
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                  disabled={offset + PAGE_SIZE >= (data.total ?? 0)}
                  className="rounded border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function JobRow({ job }: { job: Job }) {
  const report = job.triage_report;
  const techniques = report?.mitre_techniques ?? [];
  const created = new Date(job.created_at * 1000).toLocaleString();

  return (
    <tr className="hover:bg-slate-800/50 transition-colors">
      <td className="px-4 py-3 font-mono text-xs text-slate-300 max-w-xs truncate" title={job.alert_id}>
        {job.alert_id}
      </td>
      <td className="px-4 py-3">
        <StatusBadge status={job.status} />
      </td>
      <td className="px-4 py-3">
        {report?.severity ? (
          <SeverityBadge severity={report.severity} />
        ) : (
          <span className="text-slate-600 text-xs">—</span>
        )}
      </td>
      <td className="px-4 py-3">
        <MitreBadge techniques={techniques.slice(0, 3)} />
        {techniques.length > 3 && (
          <span className="text-slate-500 text-xs ml-1">+{techniques.length - 3}</span>
        )}
      </td>
      <td className="px-4 py-3 text-slate-400 text-xs">
        {job.latency_ms != null ? `${job.latency_ms.toFixed(0)} ms` : "—"}
      </td>
      <td className="px-4 py-3">
        {job.analyst_decision ? (
          <span className="text-xs font-medium text-blue-400">
            {job.analyst_decision.replace(/_/g, " ")}
          </span>
        ) : (
          <span className="text-slate-600 text-xs">Pending</span>
        )}
      </td>
      <td className="px-4 py-3 text-slate-500 text-xs">{created}</td>
      <td className="px-4 py-3">
        <Link
          href={`/jobs/${job.job_id}`}
          className="rounded px-3 py-1 text-xs font-medium bg-slate-700 hover:bg-slate-600 text-slate-200 transition-colors"
        >
          Review
        </Link>
      </td>
    </tr>
  );
}
