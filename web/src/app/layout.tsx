import type { Metadata } from "next";
import Link from "next/link";
import Nav from "@/components/Nav";
import "@fontsource-variable/public-sans";
import "@fontsource-variable/jetbrains-mono";
import "./globals.css";

export const metadata: Metadata = {
  title: "Wardvane",
  description: "Review AI triage reports, check the evidence, and decide.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <header className="sticky top-0 z-20 border-b border-rule bg-paper/85 backdrop-blur">
          <div className="mx-auto flex max-w-page items-center gap-4 px-6 py-3">
            <Link href="/" className="flex items-center gap-2.5 rounded">
              <ShieldMark />
              <span className="font-mono text-[1.0625rem] font-bold tracking-[0.12em] text-ink">WARD<span className="text-hud">VANE</span></span>
            </Link>
            <span className="hud-label hidden sm:inline">Alert triage</span>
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
  // Shield with a watching lens: the product keeps an eye on every alert.
  return (
    <svg width="22" height="24" viewBox="0 0 22 24" aria-hidden>
      <path d="M11 1 2 4.5v6.6c0 5.6 3.8 10.3 9 11.9 5.2-1.6 9-6.3 9-11.9V4.5L11 1Z" fill="#0A111C" stroke="#22D3EE" strokeWidth="1.2" />
      <circle cx="11" cy="11.5" r="4.2" fill="none" stroke="#22D3EE" strokeWidth="1.2" />
      <circle cx="11" cy="11.5" r="1.6" fill="#67E8F9" />
    </svg>
  );
}
