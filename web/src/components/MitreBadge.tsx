import type { MITRETechnique } from "@/lib/types";

interface Props {
  techniques: MITRETechnique[];
}

export default function MitreBadge({ techniques }: Props) {
  if (!techniques || techniques.length === 0) {
    return <span className="text-slate-500 text-xs">None mapped</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {techniques.map((t) => (
        <span
          key={t.technique_id}
          title={`${t.technique_name} — ${t.tactic} (confidence: ${Math.round(t.confidence * 100)}%)`}
          className="inline-flex items-center rounded px-2 py-0.5 text-xs font-mono font-semibold bg-purple-900 text-purple-200 border border-purple-700"
        >
          {t.technique_id}
        </span>
      ))}
    </div>
  );
}
