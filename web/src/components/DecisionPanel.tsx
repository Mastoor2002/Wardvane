"use client";

import { useState } from "react";
import type { AnalystDecision, Job } from "@/lib/types";
import { submitDecision } from "@/lib/api";
import { DECISIONS, decisionLabel, formatTime } from "@/lib/format";

interface Props {
  job: Job;
  onDecision: (updated: Job) => void;
}

export default function DecisionPanel({ job, onDecision }: Props) {
  const [analystId, setAnalystId] = useState("");
  const [note, setNote] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const decide = async (decision: AnalystDecision) => {
    setPending(decision);
    setError(null);
    try {
      onDecision(await submitDecision(job.job_id, decision, analystId, note));
      setNote("");
    } catch (err) {
      setError(`The decision was not saved. ${(err as Error).message}`);
    } finally {
      setPending(null);
    }
  };

  const recorded = decisionLabel(job.analyst_decision);

  return (
    <section aria-labelledby="decision-heading" className="rounded-lg border border-rule bg-surface p-4">
      <h2 id="decision-heading" className="text-sm font-semibold text-ink">Your decision</h2>

      {recorded && (
        <div className="mt-3 rounded-md bg-paper px-3 py-2">
          <p className="text-sm font-semibold text-ink">{recorded}</p>
          <p className="text-xs text-ink-soft">
            {job.analyst_id ? `${job.analyst_id}, ` : ""}
            {formatTime(job.analyst_decision_at)}
          </p>
          {job.analyst_note && <p className="mt-1 text-xs text-ink-soft">{job.analyst_note}</p>}
        </div>
      )}

      <div className="mt-3 space-y-2">
        <label className="block">
          <span className="text-xs text-ink-soft">Analyst</span>
          <input
            value={analystId}
            onChange={(e) => setAnalystId(e.target.value)}
            placeholder="Your name or ID"
            className="mt-1 w-full rounded-md border border-rule bg-surface px-3 py-1.5 text-sm text-ink placeholder:text-ink-faint"
          />
        </label>
        <label className="block">
          <span className="text-xs text-ink-soft">Note</span>
          <textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={2}
            placeholder="Why you decided this"
            className="mt-1 w-full resize-none rounded-md border border-rule bg-surface px-3 py-1.5 text-sm text-ink placeholder:text-ink-faint"
          />
        </label>
      </div>

      <div className="mt-3 flex flex-col gap-2">
        {DECISIONS.map((d, i) => (
          <button
            key={d.value}
            type="button"
            disabled={pending !== null}
            onClick={() => decide(d.value as AnalystDecision)}
            className={`rounded-md px-3 py-2 text-sm font-medium transition-colors disabled:cursor-wait disabled:opacity-60 ${
              i === 0
                ? "bg-hud text-paper hover:bg-hud-glow"
                : d.value === "ESCALATE"
                ? "border border-sev-critical/40 text-sev-critical hover:bg-failed-tint"
                : "border border-rule text-ink hover:bg-paper"
            }`}
          >
            {pending === d.value ? "Saving" : d.action}
          </button>
        ))}
      </div>
      {error && <p className="mt-2 text-xs text-failed">{error}</p>}
    </section>
  );
}
