"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const LINKS = [
  { href: "/command", label: "Command", match: (p: string) => p.startsWith("/command") },
  { href: "/", label: "Queue", match: (p: string) => p === "/" || p.startsWith("/jobs") },
  { href: "/submit", label: "Submit alert", match: (p: string) => p.startsWith("/submit") },
];

export default function Nav() {
  const path = usePathname() ?? "/";
  return (
    <nav aria-label="Main" className="flex gap-1">
      {LINKS.map((l) => {
        const active = l.match(path);
        return (
          <Link
            key={l.href}
            href={l.href}
            aria-current={active ? "page" : undefined}
            className={`rounded-md px-3 py-1.5 text-sm ${active ? "bg-hud-deep font-medium text-hud-glow ring-1 ring-hud-dim" : "text-ink-soft hover:text-ink"}`}
          >
            {l.label}
          </Link>
        );
      })}
    </nav>
  );
}
