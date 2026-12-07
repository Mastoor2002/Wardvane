"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { fetchSamples, submitAlert } from "@/lib/api";
import type { Sample } from "@/lib/types";

const COST_NOTE = "Each run makes two model calls and costs about $0.05.";

export default function SubmitPage() {
  const router = useRouter();
  const [samples, setSamples] = useState<Sample[] | null>(null);
  const [sampleError, setSampleError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [alertId, setAlertId] = useState("");
  const [text, setText] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    fetchSamples()
      .then(setSamples)
      .catch((e) => setSampleError((e as Error).message));
  }, []);

  const parsed = useMemo(() => {
    if (!text.trim()) return { ok: false as const, error: null };
    try {
      const value = JSON.parse(text);
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        return { ok: false as const, error: "The alert must be a JSON object, like { \"field\": \"value\" }." };
      }
      return { ok: true as const, value: value as Record<string, unknown>, fields: Object.keys(value).length };
    } catch (e) {
      return { ok: false as const, error: `Not valid JSON: ${(e as Error).message}` };
    }
  }, [text]);

  const pick = (s: Sample) => {
    setSelected(s.sample_id);
    setAlertId(s.sample_id);
    setText(JSON.stringify(s.raw_log, null, 2));
    setSubmitError(null);
  };

  const canSubmit = parsed.ok && alertId.trim().length > 0 && !submitting;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!parsed.ok) return;
    setSubmitting(true);
    setSubmitError(null);
    try {
      const r = await submitAlert(alertId.trim(), parsed.value);
      router.push(`/jobs/${r.job_id}`);
    } catch (err) {
      setSubmitError(`The alert was not submitted. ${(err as Error).message}`);
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-ink">Submit an alert</h1>
        <p className="mt-1 max-w-2xl text-sm text-ink-soft">
          Pick a sample or paste a raw alert as JSON. Triage runs in the background and you can watch each step.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <section aria-labelledby="samples-heading">
          <h2 id="samples-heading" className="text-sm font-semibold text-ink">Samples</h2>
          <p className="mb-3 text-xs text-ink-soft">From the evaluation set, with the answers hidden.</p>
          {sampleError && <p className="text-sm text-failed">Samples could not be loaded. {sampleError}</p>}
          {!samples && !sampleError && <p className="text-sm text-ink-soft">Loading samples</p>}
          {samples && (
            <ul className="max-h-[38rem] space-y-2 overflow-y-auto pr-1" role="listbox" aria-label="Sample alerts">
              {samples.map((s) => (
                <li key={s.sample_id}>
                  <button
                    type="button"
                    role="option"
                    aria-selected={selected === s.sample_id}
                    onClick={() => pick(s)}
                    className={`w-full rounded-lg border bg-surface p-3 text-left transition-colors ${
                      selected === s.sample_id ? "border-ink ring-1 ring-ink" : "border-rule hover:border-ink-faint"
                    }`}
                  >
                    <span className="flex items-baseline justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-ink">{s.sample_id}</span>
                      <span className="text-xs text-ink-soft">{s.source.replace(/_/g, " ")}</span>
                    </span>
                    {s.preview.map((p) => (
                      <span key={p.field} className="mt-1.5 block">
                        <span className="block text-[0.75rem] text-ink-faint">{p.field}</span>
                        <span className="line-clamp-2 block font-mono text-[0.75rem] leading-5 text-ink-soft [overflow-wrap:anywhere]">
                          {p.value}
                        </span>
                      </span>
                    ))}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        <form onSubmit={submit} className="space-y-4" aria-labelledby="alert-heading">
          <h2 id="alert-heading" className="sr-only">Alert to triage</h2>
          <label className="block">
            <span className="block text-sm font-medium text-ink">Alert ID</span>
            <input
              value={alertId}
              onChange={(e) => setAlertId(e.target.value)}
              placeholder="e.g. EDR-2026-0412"
              className="mt-1 w-full max-w-sm rounded-md border border-rule bg-surface px-3 py-2 font-mono text-sm text-ink placeholder:font-sans placeholder:text-ink-faint"
            />
          </label>
          <label className="block">
            <span className="flex items-baseline justify-between">
              <span className="text-sm font-medium text-ink">Raw alert (JSON)</span>
              {parsed.ok && <span className="text-xs text-verified">Valid JSON, {parsed.fields} fields</span>}
            </span>
            <textarea
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                setSelected(null);
              }}
              spellCheck={false}
              rows={22}
              placeholder={'{\n  "timestamp": "2026-12-04T10:15:00Z",\n  "computer": "WORKSTATION-7",\n  "process_name": "powershell.exe",\n  "command_line": "powershell -enc …"\n}'}
              className={`mt-1 w-full rounded-lg border bg-surface px-4 py-3 font-mono text-[0.8125rem] leading-6 text-ink placeholder:text-ink-faint ${
                parsed.error ? "border-failed" : "border-rule"
              }`}
              aria-invalid={!!parsed.error}
              aria-describedby="json-help"
            />
            <span id="json-help" className={`mt-1 block text-xs ${parsed.error ? "text-failed" : "text-ink-faint"}`}>
              {parsed.error ?? "Any SIEM or EDR alert works; nested fields are fine. Wazuh alerts can also go to POST /webhook/wazuh."}
            </span>
          </label>

          <div className="flex flex-wrap items-center gap-4">
            <button
              type="submit"
              disabled={!canSubmit}
              className="rounded-md bg-hud px-4 py-2 text-sm font-semibold text-paper hover:bg-hud-glow disabled:cursor-not-allowed disabled:opacity-40"
            >
              {submitting ? "Submitting" : "Run triage"}
            </button>
            <p className="text-xs text-ink-soft">{COST_NOTE}</p>
          </div>
          {submitError && <p className="text-sm text-failed">{submitError}</p>}
        </form>
      </div>
    </div>
  );
}
