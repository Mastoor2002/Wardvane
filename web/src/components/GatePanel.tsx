import type { EvidenceCitation } from "@/lib/types";

interface Props {
  status: string;
  citations: EvidenceCitation[];
  verificationErrors: string[];
}

/** Result of the deterministic verifier gate: what was checked, what failed. */
export default function GatePanel({ status, citations, verificationErrors }: Props) {
  const citationErrors = verificationErrors.filter((e) => /citation/i.test(e));
  const sigmaErrors = verificationErrors.filter((e) => !/citation/i.test(e));
  const found = citations.length - citationErrors.length;
  const passed = status === "READY_FOR_ANALYST" && verificationErrors.length === 0;

  return (
    <section
      aria-labelledby="gate-heading"
      className={`rounded-lg border bg-surface p-4 ${passed ? "border-verified/40" : "border-failed/40"}`}
    >
      <div className="flex items-center gap-2.5">
        <span
          className={`flex h-7 w-7 items-center justify-center rounded-full ${passed ? "bg-verified-tint text-verified" : "bg-failed-tint text-failed"}`}
          aria-hidden
        >
          {passed ? <Check /> : <Cross />}
        </span>
        <div>
          <h2 id="gate-heading" className="text-sm font-semibold text-ink">
            {passed ? "Passed the verifier" : "Failed the verifier"}
          </h2>
          <p className="text-xs text-ink-soft">Deterministic checks, no model involved</p>
        </div>
      </div>
      <ul className="mt-4 space-y-2 text-sm">
        <CheckItem ok={citationErrors.length === 0}>
          {citations.length
            ? `${found} of ${citations.length} citations found in the raw alert`
            : "No citations to check"}
        </CheckItem>
        <CheckItem ok={sigmaErrors.length === 0}>Sigma rule parses and validates with pySigma</CheckItem>
      </ul>
      {verificationErrors.length > 0 && (
        <ul className="mt-4 space-y-1.5 border-t border-rule-soft pt-3">
          {verificationErrors.map((e, i) => (
            <li key={i} className="break-words text-xs text-failed">{e}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

function CheckItem({ ok, children }: { ok: boolean; children: React.ReactNode }) {
  return (
    <li className="flex items-start gap-2">
      <span className={`mt-0.5 ${ok ? "text-verified" : "text-failed"}`} aria-label={ok ? "Passed" : "Failed"}>
        {ok ? <Check small /> : <Cross small />}
      </span>
      <span className="text-ink-soft">{children}</span>
    </li>
  );
}

function Check({ small }: { small?: boolean }) {
  const s = small ? 14 : 16;
  return (
    <svg width={s} height={s} viewBox="0 0 16 16" fill="none" aria-hidden>
      <path d="m3 8.5 3.2 3L13 4.5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function Cross({ small }: { small?: boolean }) {
  const s = small ? 14 : 16;
  return (
    <svg width={s} height={s} viewBox="0 0 16 16" fill="none" aria-hidden>
      <path d="m4 4 8 8M12 4l-8 8" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}
