"""
Deterministic threat-intelligence enrichment for extracted IOCs.

Supported backends
  - VirusTotal v3   — IPs, domains, file hashes (env: VT_API_KEY)
  - AbuseIPDB v2    — IPs only               (env: ABUSEIPDB_API_KEY)

When an API key is absent or empty the IOC receives a deterministic offline
mock response (offline=True, zero scores) so the pipeline never blocks or
raises.  Callers can inspect offline=True to distinguish real from mock data.

No LLM calls are made here.  All network I/O uses httpx with an explicit
timeout; every exception is caught and surfaced as an error field.
"""
from __future__ import annotations

import os

import httpx

from app.schemas import (
    AbuseIPDBEnrichment,
    EnrichmentBundle,
    ExtractedIOCs,
    IOCType,
    VTEnrichment,
    VTStats,
)

_VT_BASE = "https://www.virustotal.com/api/v3"
_ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"
_TIMEOUT = 10.0  # seconds, applied to the entire request


# ---------------------------------------------------------------------------
# Offline / mock fallbacks
# ---------------------------------------------------------------------------

def _offline_vt(value: str, ioc_type: str) -> VTEnrichment:
    return VTEnrichment(
        ioc_value=value,
        ioc_type=ioc_type,
        offline=True,
        error="VT_API_KEY not configured — offline mock",
        vt_stats=VTStats(),
    )


def _offline_abuseipdb(value: str) -> AbuseIPDBEnrichment:
    return AbuseIPDBEnrichment(
        ioc_value=value,
        offline=True,
        error="ABUSEIPDB_API_KEY not configured — offline mock",
    )


# ---------------------------------------------------------------------------
# Live lookups
# ---------------------------------------------------------------------------

def _vt_lookup(ioc_value: str, endpoint: str, ioc_type: str, vt_api_key: str) -> VTEnrichment:
    """Query VirusTotal for *ioc_value* at *endpoint* (e.g. 'ip_addresses/1.2.3.4')."""
    url = f"{_VT_BASE}/{endpoint}"
    try:
        with httpx.Client(timeout=_TIMEOUT) as client:
            resp = client.get(url, headers={"x-apikey": vt_api_key})
            if resp.status_code != 200:
                return VTEnrichment(
                    ioc_value=ioc_value,
                    ioc_type=ioc_type,
                    error=f"HTTP {resp.status_code}",
                )
            attrs = resp.json()["data"]["attributes"]
            raw = attrs.get("last_analysis_stats", {})
            return VTEnrichment(
                ioc_value=ioc_value,
                ioc_type=ioc_type,
                vt_stats=VTStats(
                    malicious=raw.get("malicious", 0),
                    suspicious=raw.get("suspicious", 0),
                    harmless=raw.get("harmless", 0),
                    undetected=raw.get("undetected", 0),
                ),
                reputation=attrs.get("reputation"),
            )
    except (httpx.TimeoutException, httpx.NetworkError) as exc:
        return VTEnrichment(
            ioc_value=ioc_value,
            ioc_type=ioc_type,
            error=f"Network error: {type(exc).__name__}",
        )
    except Exception as exc:  # pragma: no cover — unexpected transport failures
        return VTEnrichment(
            ioc_value=ioc_value,
            ioc_type=ioc_type,
            error=f"Unexpected error: {exc}",
        )


def _abuseipdb_lookup(ip: str, api_key: str) -> AbuseIPDBEnrichment:
    """Query AbuseIPDB for the given *ip* address."""
    url = f"{_ABUSEIPDB_BASE}/check"
    try:
        with httpx.Client(timeout=_TIMEOUT) as client:
            resp = client.get(
                url,
                headers={"Key": api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": "90"},
            )
            if resp.status_code != 200:
                return AbuseIPDBEnrichment(
                    ioc_value=ip,
                    error=f"HTTP {resp.status_code}",
                )
            data = resp.json()["data"]
            return AbuseIPDBEnrichment(
                ioc_value=ip,
                abuse_confidence_score=data.get("abuseConfidenceScore", 0),
                total_reports=data.get("totalReports", 0),
                isp=data.get("isp"),
                country_code=data.get("countryCode"),
            )
    except (httpx.TimeoutException, httpx.NetworkError) as exc:
        return AbuseIPDBEnrichment(
            ioc_value=ip,
            error=f"Network error: {type(exc).__name__}",
        )
    except Exception as exc:  # pragma: no cover — unexpected transport failures
        return AbuseIPDBEnrichment(
            ioc_value=ip,
            error=f"Unexpected error: {exc}",
        )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def enrich_iocs(
    iocs: ExtractedIOCs,
    *,
    vt_api_key: str | None = None,
    abuseipdb_api_key: str | None = None,
) -> EnrichmentBundle:
    """
    Enrich IPs, domains, and file hashes extracted from a SIEM alert.

    API key resolution:
      None (default) → read from environment variable VT_API_KEY / ABUSEIPDB_API_KEY
      ""  (explicit) → disable that backend; return offline mock
      "KEY"          → use that key for live lookup

    Missing or empty keys produce deterministic offline mocks (never raises).

    IOC-to-backend mapping
      IP     → VirusTotal ip_addresses endpoint + AbuseIPDB check
      DOMAIN → VirusTotal domains endpoint
      HASH   → VirusTotal files endpoint
      Others → skipped (no enrichment entry produced)
    """
    vt_key = vt_api_key if vt_api_key is not None else os.environ.get("VT_API_KEY", "")
    abuse_key = (
        abuseipdb_api_key
        if abuseipdb_api_key is not None
        else os.environ.get("ABUSEIPDB_API_KEY", "")
    )

    vt_results: list[VTEnrichment] = []
    abuse_results: list[AbuseIPDBEnrichment] = []

    for ioc in iocs.iocs:
        v, t = ioc.value, ioc.ioc_type

        if t == IOCType.IP:
            vt_results.append(
                _vt_lookup(v, f"ip_addresses/{v}", "ip", vt_key)
                if vt_key
                else _offline_vt(v, "ip")
            )
            abuse_results.append(
                _abuseipdb_lookup(v, abuse_key)
                if abuse_key
                else _offline_abuseipdb(v)
            )

        elif t == IOCType.DOMAIN:
            vt_results.append(
                _vt_lookup(v, f"domains/{v}", "domain", vt_key)
                if vt_key
                else _offline_vt(v, "domain")
            )

        elif t == IOCType.HASH:
            vt_results.append(
                _vt_lookup(v, f"files/{v}", "hash", vt_key)
                if vt_key
                else _offline_vt(v, "hash")
            )
        # PROCESS, USER, EMAIL, FILE_PATH, REGISTRY_KEY, URL, OTHER — skipped

    return EnrichmentBundle(virustotal=vt_results, abuseipdb=abuse_results)
