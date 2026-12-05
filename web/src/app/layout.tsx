import type { Metadata } from "next";
import Link from "next/link";
import Nav from "@/components/Nav";
import "@fontsource-variable/public-sans";
import "@fontsource-variable/jetbrains-mono";
import "./globals.css";

export const metadata: Metadata = {
  title: "AEGIS-T triage workbench",
  description: "Review AI triage reports, check the evidence, and decide.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <header className="border-b border-rule bg-surface">
          <div className="mx-auto flex max-w-page items-center gap-4 px-6 py-3">
            <Link href="/" className="flex items-center gap-2.5 rounded">
              <ShieldMark />
              <span className="text-[1.0625rem] font-bold tracking-tight text-ink">AEGIS-T</span>
            </Link>
            <span className="hidden text-sm text-ink-soft sm:inline">Triage workbench</span>
            <span className="h-5 w-px bg-rule" aria-hidden />
            <Nav />
          </div>
        </header>
        <main className="mx-auto max-w-page px-6 py-8">{children}</main>
      </body>
    </html>
  );
}

function ShieldMark() {
  // Shield with a highlighter stroke: the product checks evidence.
  return (
    <svg width="22" height="24" viewBox="0 0 22 24" aria-hidden>
      <path d="M11 1 2 4.5v6.6c0 5.6 3.8 10.3 9 11.9 5.2-1.6 9-6.3 9-11.9V4.5L11 1Z" fill="#1D2939" />
      <rect x="6" y="10" width="10" height="4" rx="1" fill="#FDE68A" />
    </svg>
  );
}
