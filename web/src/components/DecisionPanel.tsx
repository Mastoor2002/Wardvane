"use client";

import { useState } from "react";
import type { AnalystDecision, Job } from "@/lib/types";
import { submitDecision } from "@/lib/api";

interface Props {
  job: Job;
  onDecision: (updated: Job) => void;
}

const DECISIONS: { value: AnalystDecision; label: string; style: string }[] = [
  {
    value: "APPROVE_SIGMA",
    label: "Approve Sigma",
    style: "bg-green-800 hover:bg-green-700 text-green-100 border border-green-600",
  },
  {
    value: "ESCALATE",
    label: "Escalate",
    style: "bg-orange-800 hover:bg-orange-700 text-orange-100 border border-orange-600",
  },
  {
    value: "MARK_FALSE_POSITIVE",
    label: "False Positive",
    style: "bg-slate-700 hover:bg-slate-600 text-slate-200 border border-slate-500",
  },
  {
    value: "CLOSE",
    label: "Close",
    style: "bg-blue-900 hover:bg-blue-800 text-blue-200 border border-blue-700",
  },
];

const DECISION_STYLES: Record<string, string> = {
  APPROVE_SIGMA:       "text-green-400",
  ESCALATE:            "text-orange-400",
  MARK_FALSE_POSITIVE: "text-slate-400",
  CLOSE:               "text-blue-400",
};

export default function DecisionPanel({ job, onDecision }: Props) {
  const [analystId, setAnalystId] = useState("");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const existing = job.analyst_decision;

  const handleDecision = async (decision: AnalystDecision) => {
    setLoading(true);
    setError(null);
    try {
      const updated = await submitDecision(job.job_id, decision, analystId, note);
      onDecision(updated);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="rounded border border-slate-700 bg-slate-900 p-4 space-y-4">
      <h3 className="text-sm font-semibold text-slate-300 uppercase tracking-wider">
        Analyst Review
      </h3>

      {existing ? (
        <div className="rounded border border-slate-600 bg-slate-800 p-3">
          <p className="text-xs text-slate-400">Decision recorded</p>
          <p className={`text-base font-bold mt-0.5 ${DECISION_STYLES[existing] ?? "text-slate-200"}`}>
            {existing.replace(/_/g, " ")}
          </p>
          {job.analyst_id && (
            <p className="text-xs text-slate-500 mt-1">by {job.analyst_id}</p>
          )}
          {job.analyst_note && (
            <p className="text-xs text-slate-400 mt-1 italic">{job.analyst_note}</p>
          )}
        </div>
      ) : null}

      <div className="space-y-2">
        <input
          type="text"
          placeholder="Analyst ID (optional)"
          value={analystId}
          onChange={(e) => setAnalystId(e.target.value)}
          className="w-full rounded border border-slate-600 bg-slate-800 px-3 py-2 text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
        />
        <textarea
          placeholder="Note (optional)"
          value={note}
          onChange={(e) => setNote(e.target.value)}
          rows={2}
          className="w-full rounded border border-slate-600 bg-slate-800 px-3 py-2 text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-blue-500 resize-none"
        />
      </div>

      <div className="grid grid-cols-2 gap-2">
        {DECISIONS.map((d) => (
          <button
            key={d.value}
            onClick={() => handleDecision(d.value)}
            disabled={loading}
            className={`rounded px-3 py-2 text-sm font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${d.style}`}
          >
            {d.label}
          </button>
        ))}
      </div>

      {error && (
        <p className="text-xs text-red-400 mt-1">{error}</p>
      )}
    </div>
  );
}
