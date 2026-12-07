import { KILL_CHAIN, KILL_CHAIN_SHORT, killChainIndex } from "@/lib/format";

/** Lockheed Martin kill chain with the report's stage marked. */
export default function KillChain({ stage }: { stage?: string | null }) {
  const current = killChainIndex(stage);
  if (current < 0) {
    return (
      <p className="text-xs text-ink-faint">
        No kill-chain stage. The model did not place this activity in an attack sequence.
      </p>
    );
  }
  return (
    <div>
    <ol className="grid grid-cols-7 gap-1" aria-label={`Kill-chain stage: ${KILL_CHAIN[current]}`}>
      {KILL_CHAIN.map((name, i) => {
        const state = i < current ? "past" : i === current ? "now" : "next";
        return (
          <li key={name} aria-current={state === "now" ? "step" : undefined} className="min-w-0">
            <div
              className={`h-1.5 rounded-full ${
                state === "now" ? "bg-hud shadow-[0_0_8px_#22D3EE]" : state === "past" ? "bg-hud-dim/60" : "bg-rule-soft"
              }`}
            />
            <p
              className={`mt-1.5 truncate text-[0.75rem] leading-4 ${
                state === "now" ? "font-semibold text-ink" : "text-ink-faint"
              }`}
              title={name}
            >
              {KILL_CHAIN_SHORT[i]}
            </p>
          </li>
        );
      })}
    </ol>
    <p className="mt-2 text-sm font-medium text-ink">{KILL_CHAIN[current]}</p>
    </div>
  );
}
