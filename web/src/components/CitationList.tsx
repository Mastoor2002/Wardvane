import type { EvidenceCitation } from "@/lib/types";

interface Props {
  citations: EvidenceCitation[];
  verificationErrors: string[];
}

function isHallucinated(artifact: string, errors: string[]): boolean {
  return errors.some((e) => e.includes(artifact));
}

export default function CitationList({ citations, verificationErrors }: Props) {
  if (!citations || citations.length === 0) {
    return <p className="text-slate-500 text-sm">No citations provided.</p>;
  }
  return (
    <ul className="space-y-2">
      {citations.map((c, i) => {
        const hallucinated = isHallucinated(c.artifact, verificationErrors ?? []);
        return (
          <li
            key={i}
            className={`rounded border p-3 text-sm ${
              hallucinated
                ? "border-red-700 bg-red-950"
                : "border-green-800 bg-green-950"
            }`}
          >
            <div className="flex items-start gap-2">
              <span
                className={`mt-0.5 shrink-0 text-base ${
                  hallucinated ? "text-red-400" : "text-green-400"
                }`}
              >
                {hallucinated ? "✗" : "✓"}
              </span>
              <div className="min-w-0">
                <p
                  className={`font-mono text-xs break-all ${
                    hallucinated ? "text-red-300" : "text-green-200"
                  }`}
                >
                  {c.artifact}
                </p>
                <p className="text-slate-400 text-xs mt-0.5">
                  <span className="text-slate-500">field: </span>
                  {c.field_path}
                </p>
                <p className="text-slate-400 text-xs">{c.relevance}</p>
              </div>
            </div>
          </li>
        );
      })}
    </ul>
  );
}
