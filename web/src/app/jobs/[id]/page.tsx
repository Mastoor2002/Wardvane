"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { fetchJob, submitAlert } from "@/lib/api";
import type { Job } from "@/lib/types";
import SeverityBadge from "@/components/SeverityBadge";
import StatusBadge from "@/components/StatusBadge";
import KillChain from "@/components/KillChain";
import EvidenceView from "@/components/EvidenceView";
import GatePanel from "@/components/GatePanel";
import DecisionPanel from "@/components/DecisionPanel";
import SigmaViewer from "@/components/SigmaViewer";
import IocTable from "@/components/IocTable";
import PipelineProgress from "@/components/PipelineProgress";
import { SEVERITY_META, formatSeconds, formatTime, isRunning, severityOf } from "@/lib/format";

const POLL_MS = 1500;

export default function ReportPage() {
  const params = useParams();
  const id = Array.isArray(params.id) ? params.id[0] : params.id ?? "";
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<string | null>(null);

  const running = useRef(true);

  // Load the job, then keep polling while the pipeline is still running.
  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      try {
        const j = await fetchJob(id);
        if (cancelled) return;
        setJob(j);
        setError(null);
        running.current = isRunning(j.status);
      } catch (e) {
        if (!cancelled) setError((e as Error).message);
      }
      if (!cancelled && running.current) timer = setTimeout(load, POLL_MS);
    };
    void load();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [id]);

  if (error) {
    return (
      <div className="space-y-4">
        <BackLink />
        <div className="rounded-lg border border-failed/40 bg-failed-tint p-4 text-sm text-failed">
          This report could not be loaded. {error}
        </div>
      </div>
    );
  }
  if (!job) return <p className="py-10 text-sm text-ink-soft">Loading report</p>;
  if (isRunning(job.status) || (job.status === "FAILED" && !job.triage_report)) {
    return <PendingView job={job} />;
  }

  const report = job.triage_report;
  const errors = job.verification_errors ?? report?.verification_errors ?? [];
  const citations = report?.citations ?? [];
  const sev = severityOf(report?.severity);
  const [headline, rest] = splitSummary(report?.summary ?? "");
  const raw = (job.raw_log ?? {}) as Record<string, unknown>;
  const context = [
    ["Host", raw.computer],
    ["User", raw.user],
    ["Source", raw.source],
    ["Observed", raw.timestamp],
  ].filter(([, v]) => typeof v === "string" && v) as [string, string][];

  return (
    <div className="space-y-8">
      <BackLink />

      <header className="relative overflow-hidden rounded-lg border border-rule bg-surface px-6 pb-6 pt-5">
        <span className={`absolute inset-x-0 top-0 h-1 ${sev ? SEVERITY_META[sev].bar : "bg-rule"}`} aria-hidden />
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <SeverityBadge severity={report?.severity} size="lg" />
          <span className="font-mono text-sm font-semibold text-ink">{job.alert_id}</span>
          <StatusBadge status={job.status} />
        </div>
        <h1 className="mt-3 max-w-[62rem] text-lg font-semibold text-ink [overflow-wrap:anywhere] sm:text-xl sm:leading-8">
          {headline || job.error_message || "Triage report not available yet."}
        </h1>
        {rest && <p className="mt-2 max-w-[62rem] text-sm text-ink-soft [overflow-wrap:anywhere]">{rest}</p>}
        {context.length > 0 && (
          <dl className="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-xs">
            {context.map(([k, v]) => (
              <div key={k} className="flex gap-1.5">
                <dt className="text-ink-faint">{k}</dt>
                <dd className="font-mono text-ink-soft">{v}</dd>
              </div>
            ))}
          </dl>
        )}
        {report && (
          <div className="mt-5 grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            <div className="border-l-[3px] border-ink pl-4">
              <p className="text-xs font-medium text-ink-soft">Recommended action</p>
              <p className="mt-0.5 text-sm text-ink [overflow-wrap:anywhere]">{report.recommended_action}</p>
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-ink-soft">Kill-chain stage</p>
              <KillChain stage={report.kill_chain_stage} />
            </div>
          </div>
        )}
      </header>

      {report && (
        <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_19rem]">
          <div className="min-w-0 space-y-10">
            <div className="lg:hidden">
              <GatePanel status={job.status} citations={citations} verificationErrors={errors} />
            </div>
            <Section
              title="Evidence"
              note="Each highlight is a value the model cited, found in the raw alert. Hover a citation to locate it."
            >
              <EvidenceView rawLog={job.raw_log} citations={citations} verificationErrors={errors} />
            </Section>

            <Section title="ATT&CK techniques">
              {report.mitre_techniques.length ? (
                <ul className="divide-y divide-rule-soft rounded-lg border border-rule bg-surface">
                  {report.mitre_techniques.map((t) => (
                    <li key={t.technique_id} className="grid grid-cols-[5.5rem_minmax(0,1fr)] items-baseline gap-x-4 gap-y-0.5 px-4 py-2.5 sm:grid-cols-[6rem_minmax(0,1fr)_auto]">
                      <a
                        href={`https://attack.mitre.org/techniques/${t.technique_id.replace(".", "/")}/`}
                        target="_blank"
                        rel="noreferrer"
                        className="font-mono text-[0.8125rem] font-semibold text-ink underline decoration-rule underline-offset-4 hover:decoration-ink"
                      >
                        {t.technique_id}
                      </a>
                      <span className="min-w-0">
                        <span className="text-sm text-ink">{t.technique_name}</span>
                        <span className="ml-2 text-xs text-ink-faint">{t.tactic}</span>
                      </span>
                      <span className="col-start-2 text-xs tabular-nums text-ink-soft sm:col-start-auto">{Math.round(t.confidence * 100)}% confidence</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-ink-soft">No techniques mapped.</p>
              )}
            </Section>

            <Section title="Detection rule" note="A Sigma rule for catching this activity again.">
              <SigmaViewer sigmaYaml={report.sigma_rule} alertId={job.alert_id} />
            </Section>

            <Section title="Indicators">
              <IocTable iocs={job.iocs ?? report.iocs} enrichment={job.enrichment ?? report.enrichment} />
            </Section>
          </div>

          <aside className="space-y-4 lg:sticky lg:top-6 lg:self-start">
            <div className="hidden lg:block">
              <GatePanel status={job.status} citations={citations} verificationErrors={errors} />
            </div>
            <DecisionPanel job={job} onDecision={setJob} />
            <dl className="space-y-1.5 px-1 text-xs">
              <Meta k="Pipeline time" v={formatSeconds(job.latency_ms)} />
              <Meta k="Received" v={formatTime(job.created_at)} />
              <Meta k="Job" v={<span className="font-mono">{job.job_id.slice(0, 8)}</span>} />
            </dl>
          </aside>
        </div>
      )}
    </div>
  );
}

/** Shown while the pipeline runs, or when it stopped before producing a report. */
function PendingView({ job }: { job: Job }) {
  const router = useRouter();
  const [resubmitting, setResubmitting] = useState(false);
  const failed = job.status === "FAILED";

  const resubmit = async () => {
    setResubmitting(true);
    try {
      const r = await submitAlert(job.alert_id, (job.raw_log ?? {}) as Record<string, unknown>);
      router.push(`/jobs/${r.job_id}`);
    } catch {
      setResubmitting(false);
    }
  };

  return (
    <div className="space-y-8">
      <BackLink />
      <header className="flex flex-wrap items-center gap-x-5 gap-y-2">
        <span className="font-mono text-sm font-semibold text-ink">{job.alert_id}</span>
        <span className={`text-xs font-medium ${failed ? "text-failed" : "text-ink-soft"}`}>
          {failed ? "Pipeline error" : "Running"}
        </span>
      </header>
      <div className="grid gap-8 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <div className="space-y-4">
          <PipelineProgress stage={job.stage} createdAt={job.created_at} failed={failed} />
          {failed && (
            <div className="rounded-lg border border-failed/40 bg-failed-tint p-4">
              <p className="text-sm text-failed [overflow-wrap:anywhere]">{job.error_message ?? "The pipeline stopped without a report."}</p>
              <button
                type="button"
                onClick={resubmit}
                disabled={resubmitting}
                className="mt-3 rounded-md bg-hud px-3 py-1.5 text-sm font-semibold text-paper disabled:opacity-60"
              >
                {resubmitting ? "Resubmitting" : "Resubmit alert"}
              </button>
            </div>
          )}
        </div>
        <Section title="Alert received" note="The report appears here when triage finishes.">
          <EvidenceView rawLog={job.raw_log} citations={[]} verificationErrors={[]} showCitations={false} />
        </Section>
      </div>
    </div>
  );
}

/** First sentence becomes the headline; the rest reads as supporting text. */
function splitSummary(summary: string): [string, string] {
  const m = /^(.+?[.!?])\s+(?=[A-Z(])/.exec(summary);
  if (!m || m[1].length < 40) return [summary, ""];
  return [m[1], summary.slice(m[0].length).trim()];
}

function BackLink() {
  return (
    <Link href="/" className="inline-block rounded text-sm text-ink-soft hover:text-ink">
      Back to queue
    </Link>
  );
}

function Section({ title, note, children }: { title: string; note?: string; children: React.ReactNode }) {
  return (
    <section>
      <h2 className="text-lg font-semibold text-ink">{title}</h2>
      {note && <p className="mb-3 mt-0.5 text-sm text-ink-soft">{note}</p>}
      {!note && <div className="mb-3" />}
      {children}
    </section>
  );
}

function Meta({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="flex justify-between gap-4">
      <dt className="text-ink-faint">{k}</dt>
      <dd className="text-ink-soft">{v}</dd>
    </div>
  );
}
