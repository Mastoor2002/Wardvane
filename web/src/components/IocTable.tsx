import type { EnrichmentBundle, ExtractedIOCs } from "@/lib/types";

/** Extracted indicators with whatever threat intelligence came back for each. */
export default function IocTable({ iocs, enrichment }: { iocs?: ExtractedIOCs; enrichment?: EnrichmentBundle }) {
  const list = iocs?.iocs ?? [];
  if (!list.length) return <p className="text-sm text-ink-soft">No indicators were extracted.</p>;

  const intel = (value: string) => {
    const vt = enrichment?.virustotal.find((v) => v.ioc_value === value);
    const ab = enrichment?.abuseipdb.find((a) => a.ioc_value === value);
    if (!vt && !ab) return <span className="text-ink-faint">Not looked up</span>;
    const parts: React.ReactNode[] = [];
    if (vt) {
      parts.push(
        vt.offline || !vt.vt_stats ? (
          <span key="vt" className="text-ink-faint">VirusTotal offline</span>
        ) : (
          <span key="vt" className={vt.vt_stats.malicious > 0 ? "font-semibold text-sev-critical" : "text-ink-soft"}>
            VirusTotal {vt.vt_stats.malicious} malicious
          </span>
        ),
      );
    }
    if (ab) {
      parts.push(
        ab.offline ? (
          <span key="ab" className="text-ink-faint">AbuseIPDB offline</span>
        ) : (
          <span key="ab" className={ab.abuse_confidence_score >= 50 ? "font-semibold text-sev-critical" : "text-ink-soft"}>
            AbuseIPDB {ab.abuse_confidence_score}%
          </span>
        ),
      );
    }
    return <span className="flex flex-col gap-0.5">{parts}</span>;
  };

  const anyOffline =
    enrichment?.virustotal.some((v) => v.offline) || enrichment?.abuseipdb.some((a) => a.offline);

  return (
    <div className="overflow-x-auto rounded-lg border border-rule bg-surface">
      <table className="w-full min-w-[38rem] text-sm">
        <thead>
          <tr className="border-b border-rule-soft text-left text-xs text-ink-soft">
            <th scope="col" className="px-4 py-2 font-medium">Indicator</th>
            <th scope="col" className="px-4 py-2 font-medium">Type</th>
            <th scope="col" className="px-4 py-2 font-medium">Confidence</th>
            <th scope="col" className="px-4 py-2 font-medium">Threat intel</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-rule-soft">
          {list.map((ioc, i) => (
            <tr key={i} className="align-top">
              <td className="max-w-[28rem] break-all px-4 py-2 font-mono text-[0.8125rem] text-ink">{ioc.value}</td>
              <td className="whitespace-nowrap px-4 py-2 text-ink-soft">{ioc.ioc_type.replace(/_/g, " ")}</td>
              <td className="px-4 py-2 tabular-nums text-ink-soft">{Math.round(ioc.confidence * 100)}%</td>
              <td className="px-4 py-2 text-xs">{intel(ioc.value)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {anyOffline && (
        <p className="border-t border-rule-soft px-4 py-2 text-xs text-ink-faint">
          Threat-intel lookups ran offline. Add VT_API_KEY and ABUSEIPDB_API_KEY to the backend .env for live results.
        </p>
      )}
    </div>
  );
}
