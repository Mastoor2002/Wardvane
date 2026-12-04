"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { fetchJob } from "@/lib/api";
import type { Job } from "@/lib/types";
import StatusBadge from "@/components/StatusBadge";
import SeverityBadge from "@/components/SeverityBadge";
import MitreBadge from "@/components/MitreBadge";
import CitationList from "@/components/CitationList";
import SigmaViewer from "@/components/SigmaViewer";
import MetricsBar from "@/components/MetricsBar";
import DecisionPanel from "@/components/DecisionPanel";

export default function JobDetailPage() {
  const params = useParams();
  const id = Array.isArray(params.id) ? params.id[0] : (params.id ?? "");

  const [job, setJob] = useState<Job | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchJob(id)
      .then((data) => { if (!cancelled) setJob(data); })
      .catch((err) => { if (!cancelled) setError(String(err)); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [id]);

  if (loading) {
    return (
      <div className="flex items-center gap-2 text-slate-400 text-sm py-12">
        <div className="w-4 h-4 border-2 border-slate-500 border-t-blue-400 rounded-full animate-spin" />
        Loading job {id}…
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-4">
        <Link href="/" className="text-sm text-blue-400 hover:text-blue-300">← Back to queue</Link>
        <div className="rounded border border-red-800 bg-red-950 p-4 text-sm text-red-300">
          {error}
        </div>
      </div>
    );
  }

  if (!job) return null;

  const report = job.triage_report;
  const iocs = job.iocs ?? report?.iocs;
  const enrichment = job.enrichment ?? report?.enrichment;
  const citations = report?.citations ?? [];
  const verificationErrors = job.verification_errors ?? report?.verification_errors ?? [];
  const verifiedCitations = citations.filter(
    (c) => !verificationErrors.some((e) => e.includes(c.artifact))
  );

  return (
    <div className="space-y-6">
      {/* Nav */}
      <Link href="/" className="inline-flex items-center text-sm text-blue-400 hover:text-blue-300 gap-1">
        ← Back to queue
      </Link>

      {/* Header */}
      <div className="rounded border border-slate-700 bg-slate-900 p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs text-slate-500 uppercase tracking-wider">Alert ID</p>
            <p className="font-mono text-sm text-slate-200 break-all">{job.alert_id}</p>
            <p className="font-mono text-xs text-slate-600">{job.job_id}</p>
          </div>
          <div className="flex flex-wrap gap-2 items-center">
            <StatusBadge status={job.status} />
            {report?.severity && <SeverityBadge severity={report.severity} />}
          </div>
        </div>
      </div>

      {/* Metrics */}
      <MetricsBar
        latencyMs={job.latency_ms}
        iocCount={iocs?.iocs?.length ?? 0}
        citationCount={citations.length}
        verifiedCount={verifiedCitations.length}
        verificationErrors={verificationErrors}
      />

      {/* Error / failure message */}
      {job.error_message && (
        <div className="rounded border border-red-800 bg-red-950 p-4 text-sm text-red-300">
          <p className="font-semibold mb-1">Pipeline error</p>
          {job.error_message}
        </div>
      )}

      {report && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left column — main triage detail */}
          <div className="lg:col-span-2 space-y-6">
            {/* Summary */}
            <Section title="Executive Summary">
              <p className="text-sm text-slate-300 leading-relaxed">{report.summary}</p>
              <p className="text-xs text-slate-500 mt-2">
                Kill-chain stage:{" "}
                <span className="text-slate-300 font-medium">{report.kill_chain_stage}</span>
              </p>
              <p className="text-xs text-slate-500 mt-1">
                Recommended action:{" "}
                <span className="text-slate-300">{report.recommended_action}</span>
              </p>
            </Section>

            {/* MITRE ATT&CK */}
            <Section title="MITRE ATT&CK Techniques">
              {report.mitre_techniques.length > 0 ? (
                <div className="space-y-2">
                  {report.mitre_techniques.map((t) => (
                    <div
                      key={t.technique_id}
                      className="flex items-start gap-3 rounded border border-slate-700 bg-slate-800 p-3"
                    >
                      <span className="font-mono text-xs font-bold text-purple-300 shrink-0 mt-0.5">
                        {t.technique_id}
                      </span>
                      <div>
                        <p className="text-sm text-slate-200">{t.technique_name}</p>
                        <p className="text-xs text-slate-500">
                          {t.tactic} · {Math.round(t.confidence * 100)}% confidence
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-slate-500 text-sm">No MITRE techniques mapped.</p>
              )}
            </Section>

            {/* Evidence citations */}
            <Section title={`Evidence Citations (${verifiedCitations.length}/${citations.length} verified)`}>
              <CitationList
                citations={citations}
                verificationErrors={verificationErrors}
              />
            </Section>

            {/* Sigma rule */}
            <Section title="Sigma Detection Rule">
              <SigmaViewer sigmaYaml={report.sigma_rule} alertId={job.alert_id} />
            </Section>

            {/* IOCs */}
            {iocs && iocs.iocs.length > 0 && (
              <Section title={`Extracted IOCs (${iocs.iocs.length})`}>
                <div className="overflow-x-auto rounded border border-slate-700">
                  <table className="min-w-full text-xs">
                    <thead className="bg-slate-800 text-slate-400 uppercase tracking-wider">
                      <tr>
                        <th className="px-3 py-2 text-left">Type</th>
                        <th className="px-3 py-2 text-left">Value</th>
                        <th className="px-3 py-2 text-left">Confidence</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800 bg-slate-900">
                      {iocs.iocs.map((ioc, i) => (
                        <tr key={i}>
                          <td className="px-3 py-2 text-slate-400">{ioc.ioc_type}</td>
                          <td className="px-3 py-2 font-mono text-slate-200 break-all">{ioc.value}</td>
                          <td className="px-3 py-2 text-slate-400">
                            {Math.round(ioc.confidence * 100)}%
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Section>
            )}

            {/* Enrichment */}
            {enrichment && (
              <Section title="Threat Intelligence Enrichment">
                {enrichment.virustotal.length > 0 && (
                  <div className="space-y-2 mb-4">
                    <p className="text-xs text-slate-500 uppercase tracking-wider">VirusTotal</p>
                    {enrichment.virustotal.map((vt, i) => (
                      <div key={i} className="rounded border border-slate-700 bg-slate-800 p-3 text-xs">
                        <p className="font-mono text-slate-300 break-all">{vt.ioc_value}</p>
                        {vt.offline ? (
                          <p className="text-slate-500 mt-1">Offline mode — no data</p>
                        ) : vt.vt_stats ? (
                          <div className="flex gap-3 mt-1">
                            <span className="text-red-400">malicious: {vt.vt_stats.malicious}</span>
                            <span className="text-yellow-400">suspicious: {vt.vt_stats.suspicious}</span>
                            <span className="text-green-400">harmless: {vt.vt_stats.harmless}</span>
                          </div>
                        ) : null}
                        {vt.error && <p className="text-red-400 mt-1">{vt.error}</p>}
                      </div>
                    ))}
                  </div>
                )}
                {enrichment.abuseipdb.length > 0 && (
                  <div className="space-y-2">
                    <p className="text-xs text-slate-500 uppercase tracking-wider">AbuseIPDB</p>
                    {enrichment.abuseipdb.map((ab, i) => (
                      <div key={i} className="rounded border border-slate-700 bg-slate-800 p-3 text-xs">
                        <p className="font-mono text-slate-300">{ab.ioc_value}</p>
                        {!ab.offline && (
                          <p className="text-slate-400 mt-1">
                            Abuse score: <span className="text-orange-400">{ab.abuse_confidence_score}%</span>
                            {ab.country_code && ` · ${ab.country_code}`}
                            {ab.isp && ` · ${ab.isp}`}
                          </p>
                        )}
                        {ab.error && <p className="text-red-400 mt-1">{ab.error}</p>}
                      </div>
                    ))}
                  </div>
                )}
              </Section>
            )}

            {/* Verification errors */}
            {verificationErrors.length > 0 && (
              <Section title="Verification Errors">
                <ul className="space-y-1">
                  {verificationErrors.map((e, i) => (
                    <li key={i} className="text-xs text-yellow-300 bg-yellow-950 rounded border border-yellow-800 px-3 py-2">
                      {e}
                    </li>
                  ))}
                </ul>
              </Section>
            )}
          </div>

          {/* Right column — decision panel + summary badges */}
          <div className="space-y-6">
            <Section title="MITRE Overview">
              <MitreBadge techniques={report.mitre_techniques} />
            </Section>

            <DecisionPanel job={job} onDecision={setJob} />
          </div>
        </div>
      )}

      {/* No report yet */}
      {!report && !job.error_message && (
        <div className="rounded border border-slate-700 bg-slate-900 p-8 text-center text-slate-500 text-sm">
          Triage report not yet available. Status: {job.status}
        </div>
      )}
    </div>
  );
}

function Section({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3">
        {title}
      </h2>
      {children}
    </div>
  );
}
