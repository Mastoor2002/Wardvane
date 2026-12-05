"use client";

import { useEffect, useState } from "react";
import { PIPELINE_STEPS } from "@/lib/format";

interface Props {
  stage?: string | null;
  createdAt: number;
  failed?: boolean;
}

/** Live view of a job moving through the pipeline. */
export default function PipelineProgress({ stage, createdAt, failed }: Props) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (failed) return;
    const t = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(t);
  }, [failed]);

  const current = Math.max(0, PIPELINE_STEPS.findIndex((s) => s.key === stage));
  const elapsed = Math.max(0, Math.round(now - createdAt));

  return (
    <div className="rounded-lg border border-rule bg-surface p-5">
      <h2 className="text-sm font-semibold text-ink">{failed ? "Triage stopped" : "Triage in progress"}</h2>
      {!failed && (
        <p className="mt-0.5 text-xs tabular-nums text-ink-soft" aria-live="off">
          {elapsed}s elapsed, usually under a minute
        </p>
      )}
      <ol className="mt-4 space-y-0" aria-label="Pipeline progress">
        {PIPELINE_STEPS.map((step, i) => {
          const state = i < current ? "done" : i === current ? (failed ? "failed" : "now") : "next";
          return (
            <li key={step.key} className="relative flex gap-3 pb-4 last:pb-0" aria-current={state === "now" ? "step" : undefined}>
              {i < PIPELINE_STEPS.length - 1 && (
                <span
                  className={`absolute left-[9px] top-6 h-[calc(100%-1.25rem)] w-px ${state === "done" ? "bg-verified" : "bg-rule"}`}
                  aria-hidden
                />
              )}
              <StepDot state={state} />
              <div className="min-w-0">
                <p className={`text-sm ${state === "next" ? "text-ink-faint" : "font-medium text-ink"}`}>
                  {step.label}
                  {state === "failed" && <span className="ml-2 text-xs font-semibold text-failed">Failed here</span>}
                </p>
                {(state === "now" || state === "failed") && <p className="text-xs text-ink-soft">{step.detail}</p>}
              </div>
            </li>
          );
        })}
      </ol>
      <p className="sr-only" aria-live="polite">
        {failed ? "Triage failed" : `Current step: ${PIPELINE_STEPS[current]?.label}`}
      </p>
    </div>
  );
}

function StepDot({ state }: { state: string }) {
  if (state === "done") {
    return (
      <span className="flex h-[19px] w-[19px] shrink-0 items-center justify-center rounded-full bg-verified text-white" aria-hidden>
        <svg width="11" height="11" viewBox="0 0 16 16" fill="none">
          <path d="m3 8.5 3.2 3L13 4.5" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </span>
    );
  }
  if (state === "failed") {
    return <span className="h-[19px] w-[19px] shrink-0 rounded-full border-[5px] border-failed bg-surface" aria-hidden />;
  }
  if (state === "now") {
    return (
      <span className="relative flex h-[19px] w-[19px] shrink-0 items-center justify-center" aria-hidden>
        <span className="absolute inset-0 animate-ping rounded-full bg-marker-strong/60 motion-reduce:animate-none" />
        <span className="relative h-[19px] w-[19px] rounded-full border-[5px] border-ink bg-marker" />
      </span>
    );
  }
  return <span className="h-[19px] w-[19px] shrink-0 rounded-full border-2 border-rule bg-surface" aria-hidden />;
}
