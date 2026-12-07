"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import NetworkRadar from "@/components/command/NetworkRadar";
import PipelineFlow from "@/components/command/PipelineFlow";
import WorldMap from "@/components/command/WorldMap";
import { fetchJobs } from "@/lib/api";
import { SEVERITY_META, STATUS_LABEL, decisionLabel, severityOf } from "@/lib/format";
import { buildPicture, countryName } from "@/lib/intel";
import type { Job } from "@/lib/types";

const POLL_MS = 4000;

export default function CommandPage() {
  const [jobs, setJobs] = useState<Job[]>([]);
  const [link, setLink] = useState<"ok" | "down" | "init">("init");
  const [linkError, setLinkError] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [selectedJob, setSelectedJob] = useState<string | null>(null);
  const [now, setNow] = useState<Date | null>(null); // set in the browser only (no hydration mismatch)

  const load = useCallback(async () => {
    try {
      const res = await fetchJobs({ limit: 200 });
      setJobs(res.jobs);
      setLink("ok");
      setLinkError(null);
    } catch (e) {
      setLink("down");
      setLinkError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
    setNow(new Date());
    const t = setInterval(load, POLL_MS);
    const c = setInterval(() => setNow(new Date()), 1000);
    return () => {
      clearInterval(t);
      clearInterval(c);
    };
  }, [load]);

  const picture = useMemo(() => buildPicture(jobs), [jobs]);
  const located = picture.nodes.filter((n) => n.kind === "external" && n.country);
  const node = picture.nodes.find((n) => n.id === selectedNode) ?? null;
  const job = jobs.find((j) => j.job_id === selectedJob) ?? (node ? jobs.find((j) => node.jobIds.includes(j.job_id)) : null) ?? null;

  const sevCount = (s: string) => jobs.filter((j) => severityOf(j.triage_report?.severity) === s).length;
  const gated = jobs.filter((j) => ["READY_FOR_ANALYST", "FAILED_VERIFICATION"].includes(j.status));
  const passRate = gated.length ? Math.round((100 * gated.filter((j) => j.status === "READY_FOR_ANALYST").length) / gated.length) : null;
  const feed = [...jobs].sort((a, b) => b.updated_at - a.updated_at).slice(0, 14);

  const pickNode = (id: string) => {
    setSelectedNode(id === selectedNode ? null : id);
    setSelectedJob(null);
  };

  return (
    <div className="space-y-4">
      {/* Status strip */}
      <section className="hud-panel flex flex-wrap items-center gap-x-8 gap-y-3 px-5 py-3">
        <div>
          <p className="hud-label">Live watch</p>
          <p className="font-mono text-lg tabular-nums text-ink hud-glow">
            {now ? now.toISOString().slice(11, 19) : "--:--:--"} <span className="text-xs text-ink-faint">UTC</span>
          </p>
        </div>
        <Stat label="Alerts" value={jobs.length} />
        <Stat label="Critical" value={sevCount("critical")} tone="text-sev-critical" />
        <Stat label="High" value={sevCount("high")} tone="text-sev-high" />
        <Stat label="Awaiting analyst" value={jobs.filter((j) => j.status === "READY_FOR_ANALYST" && !j.analyst_decision).length} tone="text-hud-glow" />
        <Stat label="Gate pass" value={passRate == null ? "—" : `${passRate}%`} tone="text-verified" />
        <Stat label="Hosts in view" value={picture.nodes.filter((n) => n.kind === "host").length} />
        <div className="ml-auto flex items-center gap-2 font-mono text-[11px]">
          <span className={`h-2 w-2 rounded-full ${link === "ok" ? "bg-verified shadow-[0_0_8px_#34D399]" : link === "down" ? "bg-failed" : "bg-ink-faint"}`} />
          <span className={link === "down" ? "text-failed" : "text-ink-soft"}>
            {link === "ok" ? `LINK UP · polling ${POLL_MS / 1000}s` : link === "down" ? "LINK DOWN" : "CONNECTING"}
          </span>
        </div>
      </section>
      {linkError && <p className="rounded border border-failed/40 bg-failed-tint px-3 py-2 text-sm text-failed">{linkError}</p>}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)_19rem]">
        {/* Network radar */}
        <section className="hud-panel p-4">
          <PanelHead title="Network" note={`${picture.nodes.length} nodes · ${picture.edges.length} links`} />
          <NetworkRadar nodes={picture.nodes} edges={picture.edges} selected={selectedNode} onSelect={pickNode} />
          <Legend />
        </section>

        {/* World */}
        <section className="hud-panel p-4">
          <PanelHead title="World" note={`${located.length} located · ${picture.unlocated.length} unlocated`} />
          <WorldMap located={located} unlocated={picture.unlocated} selected={selectedNode} onSelect={pickNode} />
          <div className="mt-3">
            <p className="hud-label mb-1.5 text-ink-faint">Outside indicators</p>
            {picture.nodes.filter((n) => n.kind === "external").length === 0 ? (
              <p className="text-xs text-ink-faint">None in the current alerts.</p>
            ) : (
              <ul className="flex flex-wrap gap-1.5">
                {picture.nodes
                  .filter((n) => n.kind === "external")
                  .map((n) => (
                    <li key={n.id}>
                      <button
                        onClick={() => pickNode(n.id)}
                        className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                          n.id === selectedNode ? "border-hud bg-hud-deep text-hud-glow" : "border-rule text-ink-soft hover:border-hud-dim hover:text-ink"
                        }`}
                      >
                        <span className={n.severity ? SEVERITY_META[n.severity].text : ""}>●</span> {n.id}
                        <span className="text-ink-faint"> · {n.country ? countryName(n.country) : n.detail}</span>
                      </button>
                    </li>
                  ))}
              </ul>
            )}
          </div>
        </section>

        {/* Feed + dossier */}
        <aside className="space-y-4">
          <section className="hud-panel p-4">
            <PanelHead title={job ? "Target" : "Select a node"} note={node ? node.detail : undefined} />
            {job ? <Dossier job={job} nodeLabel={node?.label} /> : (
              <p className="text-sm text-ink-faint">Click a host, an outside indicator or an alert to see what Wardvane found.</p>
            )}
          </section>
          <section className="hud-panel p-4">
            <PanelHead title="Live feed" note="newest first" />
            <ul className="space-y-1">
              {feed.map((j) => {
                const sev = severityOf(j.triage_report?.severity);
                const active = job?.job_id === j.job_id;
                return (
                  <li key={j.job_id}>
                    <button
                      onClick={() => {
                        setSelectedJob(j.job_id);
                        setSelectedNode(null);
                      }}
                      className={`flex w-full items-center gap-2 rounded px-2 py-1 text-left font-mono text-[11.5px] ${active ? "bg-hud-deep ring-1 ring-hud-dim" : "hover:bg-raised"}`}
                    >
                      <span className="tabular-nums text-ink-faint">{new Date(j.updated_at * 1000).toISOString().slice(11, 19)}</span>
                      <span className={`w-14 shrink-0 ${sev ? SEVERITY_META[sev].text : "text-ink-faint"}`}>{sev ? SEVERITY_META[sev].label.toUpperCase() : "····"}</span>
                      <span className="truncate text-ink">{j.alert_id}</span>
                    </button>
                  </li>
                );
              })}
              {feed.length === 0 && <li className="text-sm text-ink-faint">No alerts yet. Submit one to watch it move.</li>}
            </ul>
          </section>
        </aside>
      </div>

      {/* How it works, live */}
      <section className="hud-panel p-4">
        <PanelHead title="How Wardvane works" note={job ? `tracing ${job.alert_id}` : "live: where every alert is now"} />
        <PipelineFlow jobs={jobs} selected={job} />
      </section>
    </div>
  );
}

function Stat({ label, value, tone = "text-ink" }: { label: string; value: number | string; tone?: string }) {
  return (
    <div>
      <p className="font-mono text-[10px] uppercase tracking-[0.14em] text-ink-faint">{label}</p>
      <p className={`font-mono text-lg tabular-nums ${tone}`}>{value}</p>
    </div>
  );
}

function PanelHead({ title, note }: { title: string; note?: string }) {
  return (
    <div className="mb-2 flex items-baseline justify-between gap-2 border-b border-rule pb-2">
      <h2 className="hud-label">{title}</h2>
      {note && <span className="truncate font-mono text-[10.5px] text-ink-faint">{note}</span>}
    </div>
  );
}

function Legend() {
  return (
    <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10.5px] text-ink-faint">
      <li><span className="mr-1 inline-block h-2 w-2 rotate-45 border border-hud" />host</li>
      <li><span className="mr-1 inline-block h-2 w-2 rounded-full bg-ink-faint" />outside indicator</li>
      <li><span className="mr-1 text-sev-critical">→</span>lateral movement</li>
      <li><span className="mr-1 text-hud">┄</span>contact named in an alert</li>
    </ul>
  );
}

function Dossier({ job, nodeLabel }: { job: Job; nodeLabel?: string }) {
  const r = job.triage_report;
  const sev = severityOf(r?.severity);
  return (
    <div className="space-y-3 text-sm">
      {nodeLabel && <p className="font-mono text-xs text-ink-faint">node: <span className="text-ink">{nodeLabel}</span></p>}
      <div className="flex items-center justify-between gap-2">
        <p className="font-mono text-base text-ink">{job.alert_id}</p>
        {sev && <span className={`rounded border border-current px-1.5 py-0.5 font-mono text-[10.5px] ${SEVERITY_META[sev].text}`}>{SEVERITY_META[sev].label.toUpperCase()}</span>}
      </div>
      <p className="font-mono text-[11px] text-ink-soft">
        {STATUS_LABEL[job.status] ?? job.status}
        {job.analyst_decision ? ` · ${decisionLabel(job.analyst_decision)}` : ""}
        {r?.kill_chain_stage ? ` · ${r.kill_chain_stage}` : ""}
      </p>
      {r?.summary && <p className="line-clamp-6 leading-6 text-ink-soft">{r.summary}</p>}
      {r?.mitre_techniques?.length ? (
        <ul className="flex flex-wrap gap-1">
          {r.mitre_techniques.map((t) => (
            <li key={t.technique_id} className="rounded bg-hud-deep px-1.5 py-0.5 font-mono text-[10.5px] text-hud-glow" title={t.technique_name}>
              {t.technique_id}
            </li>
          ))}
        </ul>
      ) : null}
      <Link href={`/jobs/${job.job_id}`} className="inline-block rounded bg-hud px-3 py-1.5 text-xs font-semibold text-paper hover:bg-hud-glow">
        Open full report →
      </Link>
    </div>
  );
}
