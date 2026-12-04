interface Props {
  latencyMs?: number;
  iocCount?: number;
  citationCount?: number;
  verifiedCount?: number;
  verificationErrors?: string[];
}

export default function MetricsBar({
  latencyMs,
  iocCount = 0,
  citationCount = 0,
  verifiedCount = 0,
  verificationErrors = [],
}: Props) {
  const gateOk = verificationErrors.length === 0;
  return (
    <div className="flex flex-wrap gap-4 rounded border border-slate-700 bg-slate-900 px-4 py-3 text-sm">
      {latencyMs != null && (
        <Metric label="Pipeline latency" value={`${latencyMs.toFixed(0)} ms`} />
      )}
      <Metric label="IOCs" value={String(iocCount)} />
      <Metric
        label="Citations"
        value={`${verifiedCount} / ${citationCount} verified`}
        highlight={verifiedCount < citationCount}
      />
      <Metric
        label="Gate"
        value={gateOk ? "PASS" : `FAIL (${verificationErrors.length})`}
        highlight={!gateOk}
        ok={gateOk}
      />
    </div>
  );
}

function Metric({
  label,
  value,
  highlight,
  ok,
}: {
  label: string;
  value: string;
  highlight?: boolean;
  ok?: boolean;
}) {
  const color =
    ok === true
      ? "text-green-400"
      : ok === false || highlight
      ? "text-yellow-400"
      : "text-slate-200";
  return (
    <div>
      <p className="text-xs text-slate-500 uppercase tracking-wider">{label}</p>
      <p className={`text-sm font-semibold ${color}`}>{value}</p>
    </div>
  );
}
