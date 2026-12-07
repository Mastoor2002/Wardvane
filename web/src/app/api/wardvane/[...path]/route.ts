/**
 * Server-side proxy from the workbench to the Wardvane API.
 *
 * The browser calls /api/wardvane/...; this handler forwards the request and
 * adds the API key from WARDVANE_API_KEY, which lives only in the dashboard
 * server's environment (web/.env.local) and is never sent to browsers.
 * Only the endpoints the workbench uses are forwarded.
 */
import { NextRequest } from "next/server";

export const dynamic = "force-dynamic";

const API_URL = (process.env.WARDVANE_API_URL ?? "http://127.0.0.1:8000").replace(/\/$/, "");

const ALLOWED: { method: string; pattern: RegExp }[] = [
  { method: "GET", pattern: /^triage$/ },
  { method: "POST", pattern: /^triage$/ },
  { method: "GET", pattern: /^triage\/[A-Za-z0-9-]{1,64}$/ },
  { method: "POST", pattern: /^triage\/[A-Za-z0-9-]{1,64}\/decision$/ },
  { method: "GET", pattern: /^samples$/ },
  { method: "GET", pattern: /^health$/ },
];

type Ctx = { params: Promise<{ path: string[] }> };

async function forward(req: NextRequest, ctx: Ctx): Promise<Response> {
  const { path } = await ctx.params;
  const target = path.join("/");
  if (!ALLOWED.some((a) => a.method === req.method && a.pattern.test(target))) {
    return Response.json({ detail: "Not available through the workbench proxy" }, { status: 404 });
  }

  const key = process.env.WARDVANE_API_KEY;
  if (!key) {
    return Response.json(
      { detail: "The dashboard has no API key. Run scripts/setup_secrets.py, then restart the dashboard." },
      { status: 500 },
    );
  }

  let upstream: Response;
  try {
    upstream = await fetch(`${API_URL}/${target}${req.nextUrl.search}`, {
      method: req.method,
      headers: { "Content-Type": "application/json", "X-API-Key": key },
      body: req.method === "POST" ? await req.text() : undefined,
      cache: "no-store",
    });
  } catch {
    return Response.json({ detail: `Could not reach the Wardvane API at ${API_URL}. Is it running?` }, { status: 502 });
  }

  const headers = new Headers({ "Content-Type": upstream.headers.get("content-type") ?? "application/json" });
  const retryAfter = upstream.headers.get("retry-after");
  if (retryAfter) headers.set("Retry-After", retryAfter);
  return new Response(await upstream.text(), { status: upstream.status, headers });
}

export { forward as GET, forward as POST };
