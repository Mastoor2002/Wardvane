export interface VTStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
}

export interface VTEnrichment {
  source: string;
  ioc_value: string;
  ioc_type: string;
  vt_stats?: VTStats;
  reputation?: number;
  error?: string;
  offline: boolean;
}

export interface AbuseIPDBEnrichment {
  source: string;
  ioc_value: string;
  abuse_confidence_score: number;
  total_reports: number;
  isp?: string;
  country_code?: string;
  error?: string;
  offline: boolean;
}

export interface EnrichmentBundle {
  virustotal: VTEnrichment[];
  abuseipdb: AbuseIPDBEnrichment[];
}

export interface ExtractedIOC {
  value: string;
  ioc_type: string;
  confidence: number;
  raw_reference: string;
}

export interface ExtractedIOCs {
  alert_id: string;
  iocs: ExtractedIOC[];
}

export interface MITRETechnique {
  technique_id: string;
  technique_name: string;
  tactic: string;
  confidence: number;
}

export interface EvidenceCitation {
  artifact: string;
  field_path: string;
  relevance: string;
}

export interface TriageReport {
  alert_id: string;
  severity: string;
  summary: string;
  kill_chain_stage: string;
  mitre_techniques: MITRETechnique[];
  citations: EvidenceCitation[];
  sigma_rule: string;
  recommended_action: string;
  status: string;
  iocs?: ExtractedIOCs;
  enrichment?: EnrichmentBundle;
  verification_errors: string[];
}

export interface Job {
  job_id: string;
  alert_id: string;
  status: string;
  stage?: string | null;
  created_at: number;
  updated_at: number;
  raw_log?: Record<string, unknown>;
  sanitized_log?: Record<string, unknown>;
  iocs?: ExtractedIOCs;
  enrichment?: EnrichmentBundle;
  triage_report?: TriageReport;
  verification_errors?: string[];
  latency_ms?: number;
  error_message?: string;
  analyst_decision?: string;
  analyst_decision_at?: number;
  analyst_id?: string;
  analyst_note?: string;
}

export interface Sample {
  sample_id: string;
  source: string;
  host: string;
  preview: { field: string; value: string }[];
  raw_log: Record<string, unknown>;
}

export interface SubmitResponse {
  job_id: string;
  alert_id: string;
  status: string;
  stage: string;
}

export interface JobListResponse {
  jobs: Job[];
  total: number;
  limit: number;
  offset: number;
}

export type AnalystDecision =
  | "APPROVE_SIGMA"
  | "ESCALATE"
  | "MARK_FALSE_POSITIVE"
  | "CLOSE";
