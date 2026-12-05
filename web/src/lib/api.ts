import type { AnalystDecision, Job, JobListResponse, Sample, SubmitResponse } from "./types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText);
    throw new Error(`HTTP ${res.status}: ${text}`);
  }
  return res.json() as Promise<T>;
}

export interface ListParams {
  status?: string;
  analyst_decision?: string;
  limit?: number;
  offset?: number;
}

export async function fetchJobs(params: ListParams = {}): Promise<JobListResponse> {
  const qs = new URLSearchParams();
  if (params.status) qs.set("status", params.status);
  if (params.analyst_decision) qs.set("analyst_decision", params.analyst_decision);
  if (params.limit != null) qs.set("limit", String(params.limit));
  if (params.offset != null) qs.set("offset", String(params.offset));
  const q = qs.toString();
  return request<JobListResponse>(`/triage${q ? `?${q}` : ""}`);
}

export async function fetchJob(jobId: string): Promise<Job> {
  return request<Job>(`/triage/${jobId}`);
}

export async function submitDecision(
  jobId: string,
  decision: AnalystDecision,
  analystId = "",
  note = "",
): Promise<Job> {
  return request<Job>(`/triage/${jobId}/decision`, {
    method: "POST",
    body: JSON.stringify({ decision, analyst_id: analystId, note }),
  });
}

export async function submitAlert(alertId: string, rawLog: Record<string, unknown>): Promise<SubmitResponse> {
  return request<SubmitResponse>("/triage", {
    method: "POST",
    body: JSON.stringify({ alert_id: alertId, raw_log: rawLog }),
  });
}

export async function fetchSamples(): Promise<Sample[]> {
  return (await request<{ samples: Sample[] }>("/samples")).samples;
}
