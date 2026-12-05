"use client";

import { useMemo, useState } from "react";
import type { EvidenceCitation } from "@/lib/types";
import { mapEvidence, type TelemetryRow } from "@/lib/evidence";

interface Props {
  rawLog?: Record<string, unknown>;
  citations: EvidenceCitation[];
  verificationErrors: string[];
  /** Hide the citation list, e.g. while triage is still running. */
  showCitations?: boolean;
}

/**
 * The raw alert as the model saw it, with every cited artifact highlighted
 * and numbered. Hover or focus a citation to find its evidence.
 */
export default function EvidenceView({ rawLog, citations, verificationErrors, showCitations = true }: Props) {
  const [active, setActive] = useState<number | null>(null);
  const { rows, located } = useMemo(() => mapEvidence(rawLog ?? {}, citations), [rawLog, citations]);
  const rejected = (c: EvidenceCitation) => verificationErrors.some((e) => e.includes(c.artifact));
  const citedCount = rows.filter((r) => r.marks.length).length;

  const table = (
      <div className="overflow-hidden rounded-lg border border-rule bg-surface">
        <div className="flex items-baseline justify-between border-b border-rule-soft px-4 py-2.5">
          <p className="text-xs text-ink-soft">Raw alert, {rows.length} fields</p>
          {showCitations && <p className="text-xs text-ink-soft">{citedCount} cited</p>}
        </div>
        <dl className="divide-y divide-rule-soft font-mono text-[0.8125rem] leading-6">
          {rows.map((row) => (
            <Row key={row.path} row={row} active={active} />
          ))}
        </dl>
      </div>
  );
  if (!showCitations) return table;

  return (
    <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
      {table}

      <ol className="space-y-3" aria-label="Evidence citations">
        {citations.map((c, i) => {
          const n = i + 1;
          const bad = rejected(c);
          return (
            <li key={n}>
              <button
                type="button"
                onMouseEnter={() => setActive(n)}
                onMouseLeave={() => setActive(null)}
                onFocus={() => setActive(n)}
                onBlur={() => setActive(null)}
                className={`w-full rounded-lg border bg-surface p-3 text-left transition-colors ${
                  active === n ? "border-marker-edge" : "border-rule"
                }`}
              >
                <span className="flex items-start gap-2.5">
                  <span
                    className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded text-[0.6875rem] font-bold ${
                      bad ? "bg-failed text-white" : "bg-marker text-marker-edge"
                    }`}
                  >
                    {n}
                  </span>
                  <span className="min-w-0">
                    <span className="block text-sm text-ink">{c.relevance}</span>
                    <span className="mt-1 block text-xs text-ink-faint">
                      {c.field_path}
                      {bad ? (
                        <span className="ml-2 font-semibold text-failed">Not found in alert</span>
                      ) : located[i] ? null : (
                        <span className="ml-2 text-ink-soft">Verified by the gate</span>
                      )}
                    </span>
                  </span>
                </span>
              </button>
            </li>
          );
        })}
        {citations.length === 0 && (
          <li className="text-sm text-ink-soft">The model cited no evidence for this report.</li>
        )}
      </ol>
    </div>
  );
}

function Row({ row, active }: { row: TelemetryRow; active: number | null }) {
  const cited = row.marks.length > 0;
  return (
    <div className={`grid grid-cols-1 gap-x-4 px-4 py-1.5 sm:grid-cols-[minmax(8rem,14rem)_1fr] ${cited ? "bg-marker/10" : ""}`}>
      <dt className={`truncate ${cited ? "font-semibold text-ink" : "text-ink-faint"}`} title={row.path}>
        {row.path}
      </dt>
      <dd className="min-w-0 break-all text-ink">{renderMarked(row, active)}</dd>
    </div>
  );
}

function renderMarked(row: TelemetryRow, active: number | null) {
  if (!row.marks.length) return row.value;
  const parts: React.ReactNode[] = [];
  let at = 0;
  row.marks.forEach((m, i) => {
    if (m.start > at) parts.push(row.value.slice(at, m.start));
    parts.push(
      <mark key={i} className="evidence-mark text-ink" data-active={active != null && m.cites.includes(active)}>
        {row.value.slice(m.start, m.end)}
      </mark>,
    );
    parts.push(
      <span key={`r${i}`} className="cite-ref">
        {m.cites.join(",")}
      </span>,
    );
    at = m.end;
  });
  if (at < row.value.length) parts.push(row.value.slice(at));
  return parts;
}
