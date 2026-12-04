from __future__ import annotations

from enum import Enum
from typing import List, Literal, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Threat-intelligence enrichment models
# ---------------------------------------------------------------------------


class VTStats(BaseModel):
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0


class VTEnrichment(BaseModel):
    source: str = "virustotal"
    ioc_value: str
    ioc_type: str = ""
    vt_stats: Optional[VTStats] = None
    reputation: Optional[int] = None
    error: Optional[str] = None
    offline: bool = False


class AbuseIPDBEnrichment(BaseModel):
    source: str = "abuseipdb"
    ioc_value: str
    abuse_confidence_score: int = 0
    total_reports: int = 0
    isp: Optional[str] = None
    country_code: Optional[str] = None
    error: Optional[str] = None
    offline: bool = False


class EnrichmentBundle(BaseModel):
    virustotal: List[VTEnrichment] = Field(default_factory=list)
    abuseipdb: List[AbuseIPDBEnrichment] = Field(default_factory=list)


class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    URL = "url"
    EMAIL = "email"
    FILE_PATH = "file_path"
    REGISTRY_KEY = "registry_key"
    PROCESS = "process"
    USER = "user"
    OTHER = "other"


class ExtractedIOC(BaseModel):
    value: str = Field(description="Exact IOC value as it appears in the alert")
    ioc_type: IOCType = Field(description="Category of this IOC")
    confidence: float = Field(ge=0.0, le=1.0, description="Confidence score 0–1")
    raw_reference: str = Field(
        description="Verbatim text snippet from the alert where this IOC was found"
    )


class ExtractedIOCs(BaseModel):
    alert_id: str = Field(default="", description="Parent alert identifier")
    iocs: List[ExtractedIOC] = Field(default_factory=list)


class EvidenceCitation(BaseModel):
    artifact: str = Field(
        description="Verbatim text that exists literally in the raw telemetry"
    )
    field_path: str = Field(
        description="Dot-notation path to the source field, e.g. 'process.command_line'"
    )
    relevance: str = Field(description="Why this artifact supports the finding")


class MITRETechnique(BaseModel):
    technique_id: str = Field(
        description=(
            "Most specific MITRE ATT&CK ID the evidence supports. Include the "
            "sub-technique suffix whenever the telemetry shows it, e.g. T1059.001 "
            "(PowerShell), T1053.005 (Scheduled Task), T1003.001 (LSASS Memory), "
            "T1021.001 (Remote Desktop Protocol), T1071.001 (Web Protocols), "
            "T1566.001 (Spearphishing Attachment). Use the parent ID only when the "
            "sub-technique genuinely cannot be determined."
        )
    )
    technique_name: str
    tactic: str = Field(description="Parent tactic, e.g. 'Execution'")
    confidence: float = Field(ge=0.0, le=1.0)


# ---------------------------------------------------------------------------
# Structured Sigma rule — the model fills these fields, code renders the YAML
# (see app.sigma_render).  Asking an LLM to hand-write YAML inside a JSON
# string fails intermittently (rules collapsed onto one line); structured
# fields + deterministic serialisation remove that failure class entirely.
# ---------------------------------------------------------------------------


class SigmaFieldMatch(BaseModel):
    field: str = Field(
        description="Sigma taxonomy field name for the logsource, e.g. Image, CommandLine, "
                    "ParentImage, TargetObject, DestinationIp, EventID"
    )
    modifier: Optional[
        Literal["contains", "startswith", "endswith", "re", "cidr", "contains|all"]
    ] = Field(default=None, description="Optional Sigma value modifier; omit for exact match")
    values: List[str] = Field(
        description="One or more values; several values are OR-ed together"
    )


class SigmaSelection(BaseModel):
    name: str = Field(
        description="Identifier used in the condition: lowercase letters, digits and "
                    "underscores only, e.g. selection, selection_parent, filter_legit"
    )
    matches: List[SigmaFieldMatch] = Field(
        description="Field matches that must ALL be true for this selection"
    )


class SigmaLogsource(BaseModel):
    category: Optional[str] = Field(default=None, description="e.g. process_creation, network_connection")
    product: Optional[str] = Field(default=None, description="e.g. windows, linux")
    service: Optional[str] = Field(default=None, description="e.g. security, sysmon")


class SigmaRuleSpec(BaseModel):
    title: str
    description: str = Field(description="One or two sentences on what the rule detects")
    status: Literal["experimental", "test", "stable"] = Field(
        description='Use "experimental" unless you have high confidence'
    )
    level: Literal["informational", "low", "medium", "high", "critical"]
    logsource: SigmaLogsource
    selections: List[SigmaSelection] = Field(description="Named selections referenced by condition")
    condition: str = Field(
        description="Sigma condition over the selection names, e.g. 'selection and not filter_legit'"
    )
    falsepositives: List[str] = Field(default_factory=list)


class TriageStatus(str, Enum):
    READY_FOR_ANALYST = "READY_FOR_ANALYST"
    PENDING_VERIFICATION = "PENDING_VERIFICATION"
    FAILED_VERIFICATION = "FAILED_VERIFICATION"


class JobStatus(str, Enum):
    """Full pipeline lifecycle status stored in the jobs table.

    QUEUED / PROCESSING are transient states the HTTP handler writes as the
    request moves through the pipeline.  The terminal states mirror
    TriageStatus values so they can be stored as plain strings without a
    mapping table.
    """
    QUEUED = "QUEUED"
    PROCESSING = "PROCESSING"
    PENDING_VERIFICATION = "PENDING_VERIFICATION"
    READY_FOR_ANALYST = "READY_FOR_ANALYST"
    FAILED_VERIFICATION = "FAILED_VERIFICATION"
    FAILED = "FAILED"


class AnalystDecision(str, Enum):
    APPROVE_SIGMA = "APPROVE_SIGMA"
    ESCALATE = "ESCALATE"
    MARK_FALSE_POSITIVE = "MARK_FALSE_POSITIVE"
    CLOSE = "CLOSE"


class TriageReport(BaseModel):
    alert_id: str = Field(default="", description="Alert identifier set by the caller")
    severity: str = Field(
        description="One of: critical, high, medium, low, informational"
    )
    summary: str = Field(description="Executive summary of the threat")
    kill_chain_stage: str = Field(
        description="Lockheed-Martin kill-chain stage, e.g. 'Exploitation'"
    )
    mitre_techniques: List[MITRETechnique]
    citations: List[EvidenceCitation] = Field(
        description="Evidence citations; every artifact must exist verbatim in raw telemetry"
    )
    sigma_rule: str = Field(description="Sigma detection rule as a YAML string")
    recommended_action: str
    sigma_spec: Optional[SigmaRuleSpec] = Field(
        default=None, description="Structured rule the YAML was rendered from (set by the pipeline)"
    )
    status: TriageStatus = Field(default=TriageStatus.PENDING_VERIFICATION)
    iocs: Optional[ExtractedIOCs] = None
    enrichment: Optional[EnrichmentBundle] = None
    verification_errors: List[str] = Field(default_factory=list)


class TriageDraft(BaseModel):
    """What the LLM produces — the response schema for every provider.

    It leaves out caller-controlled fields (alert_id, status, iocs,
    enrichment, verification_errors) so the model spends no tokens on them
    and cannot set them, and it carries the Sigma rule as structured fields.
    The pipeline turns it into a TriageReport (app.triage_agent).
    """
    severity: Literal["critical", "high", "medium", "low", "informational"]
    summary: str = Field(description="Executive summary of the threat")
    kill_chain_stage: str = Field(
        description="Lockheed-Martin kill-chain stage, e.g. 'Exploitation'"
    )
    mitre_techniques: List[MITRETechnique]
    citations: List[EvidenceCitation] = Field(
        description="Evidence citations; every artifact must exist verbatim in raw telemetry"
    )
    sigma: SigmaRuleSpec = Field(
        description="Sigma detection rule for this activity, as structured fields (not YAML)"
    )
    recommended_action: str
