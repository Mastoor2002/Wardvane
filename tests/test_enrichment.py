"""
Unit tests for app/enrichment.py.

All tests are deterministic — no real HTTP calls are made.

Coverage areas
  Offline fallback  — when API keys are absent, offline=True mocks are returned
  VirusTotal        — IP, domain, hash lookups; HTTP errors; network timeouts
  AbuseIPDB         — IP lookups; HTTP errors; network timeouts
  Integration       — enrich_iocs routing logic, env-var key fallback, mixed modes
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from app.enrichment import enrich_iocs
from app.schemas import (
    EnrichmentBundle,
    ExtractedIOC,
    ExtractedIOCs,
    IOCType,
)

# ---------------------------------------------------------------------------
# Test-data helpers
# ---------------------------------------------------------------------------


def _make_iocs(*pairs: tuple[str, IOCType]) -> ExtractedIOCs:
    return ExtractedIOCs(
        alert_id="test-alert",
        iocs=[
            ExtractedIOC(value=v, ioc_type=t, confidence=0.9, raw_reference=v)
            for v, t in pairs
        ],
    )


def _vt_resp(
    malicious: int = 0,
    suspicious: int = 0,
    harmless: int = 50,
    undetected: int = 10,
    reputation: int = 0,
) -> MagicMock:
    r = MagicMock()
    r.status_code = 200
    r.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                },
                "reputation": reputation,
            }
        }
    }
    return r


def _abuse_resp(
    score: int = 0,
    reports: int = 0,
    isp: str = "Test ISP",
    country: str = "US",
) -> MagicMock:
    r = MagicMock()
    r.status_code = 200
    r.json.return_value = {
        "data": {
            "abuseConfidenceScore": score,
            "totalReports": reports,
            "isp": isp,
            "countryCode": country,
        }
    }
    return r


def _error_resp(status: int) -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {}
    return r


class _PatchedClient:
    """
    Context-manager helper that patches httpx.Client with a single mock
    client whose .get() dispatches responses by URL substring.

    Usage::

        responses = {
            "ip_addresses": _vt_resp(malicious=5),
            "abuseipdb":    _abuse_resp(score=80),
        }
        with _PatchedClient(responses):
            result = enrich_iocs(iocs, vt_api_key="X", abuseipdb_api_key="Y")
    """

    def __init__(self, url_map: dict[str, MagicMock | Exception]):
        self._url_map = url_map
        self._mock_client = MagicMock()
        self._mock_instance = MagicMock()
        self._mock_instance.__enter__.return_value = self._mock_client
        self._mock_instance.__exit__.return_value = False
        self._patcher = patch(
            "app.enrichment.httpx.Client", return_value=self._mock_instance
        )

    def __enter__(self):
        self._patcher.start()

        def _dispatch(url, **kwargs):
            for fragment, resp in self._url_map.items():
                if fragment in url:
                    if isinstance(resp, Exception):
                        raise resp
                    return resp
            return _error_resp(404)

        self._mock_client.get.side_effect = _dispatch
        return self._mock_client

    def __exit__(self, *args):
        self._patcher.stop()


# ===========================================================================
# OFFLINE FALLBACK
# ===========================================================================


class TestOfflineFallback:
    def test_no_keys_ip_vt_offline(self):
        iocs = _make_iocs(("10.0.1.1", IOCType.IP))
        bundle = enrich_iocs(iocs, vt_api_key="", abuseipdb_api_key="")
        assert len(bundle.virustotal) == 1
        assert bundle.virustotal[0].offline is True

    def test_no_keys_ip_abuseipdb_offline(self):
        iocs = _make_iocs(("10.0.1.1", IOCType.IP))
        bundle = enrich_iocs(iocs, vt_api_key="", abuseipdb_api_key="")
        assert len(bundle.abuseipdb) == 1
        assert bundle.abuseipdb[0].offline is True

    def test_offline_vt_has_zero_stats(self):
        iocs = _make_iocs(("evil.com", IOCType.DOMAIN))
        bundle = enrich_iocs(iocs, vt_api_key="")
        vt = bundle.virustotal[0]
        assert vt.vt_stats is not None
        assert vt.vt_stats.malicious == 0
        assert vt.vt_stats.suspicious == 0

    def test_offline_abuseipdb_has_zero_score(self):
        iocs = _make_iocs(("192.168.1.1", IOCType.IP))
        bundle = enrich_iocs(iocs, vt_api_key="", abuseipdb_api_key="")
        abuse = bundle.abuseipdb[0]
        assert abuse.abuse_confidence_score == 0
        assert abuse.total_reports == 0

    def test_offline_error_message_descriptive(self):
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        bundle = enrich_iocs(iocs, vt_api_key="", abuseipdb_api_key="")
        assert bundle.virustotal[0].error is not None
        assert "offline" in bundle.virustotal[0].error.lower()
        assert bundle.abuseipdb[0].error is not None
        assert "offline" in bundle.abuseipdb[0].error.lower()

    def test_no_iocs_returns_empty_bundle(self):
        bundle = enrich_iocs(ExtractedIOCs(alert_id="x"), vt_api_key="", abuseipdb_api_key="")
        assert bundle.virustotal == []
        assert bundle.abuseipdb == []

    def test_non_enrichable_ioc_types_skipped(self):
        """PROCESS, USER, EMAIL, FILE_PATH produce no enrichment entries."""
        iocs = _make_iocs(
            ("cmd.exe", IOCType.PROCESS),
            ("DOMAIN\\jsmith", IOCType.USER),
            ("user@test.com", IOCType.EMAIL),
            ("HKCU\\Software\\Malware", IOCType.REGISTRY_KEY),
        )
        bundle = enrich_iocs(iocs, vt_api_key="", abuseipdb_api_key="")
        assert bundle.virustotal == []
        assert bundle.abuseipdb == []

    def test_returns_enrichment_bundle_type(self):
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        bundle = enrich_iocs(iocs, vt_api_key="", abuseipdb_api_key="")
        assert isinstance(bundle, EnrichmentBundle)

    def test_ioc_value_preserved(self):
        iocs = _make_iocs(("192.168.100.1", IOCType.IP))
        bundle = enrich_iocs(iocs, vt_api_key="", abuseipdb_api_key="")
        assert bundle.virustotal[0].ioc_value == "192.168.100.1"
        assert bundle.abuseipdb[0].ioc_value == "192.168.100.1"


# ===========================================================================
# VIRUSTOTAL — MOCKED HTTP
# ===========================================================================


class TestVirusTotalMocked:
    def test_ip_lookup_success(self):
        iocs = _make_iocs(("185.220.101.1", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _vt_resp(malicious=10, suspicious=2, harmless=30, reputation=-15),
            "abuseipdb": _abuse_resp(),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        vt = bundle.virustotal[0]
        assert vt.offline is False
        assert vt.error is None
        assert vt.ioc_type == "ip"
        assert vt.vt_stats is not None
        assert vt.vt_stats.malicious == 10
        assert vt.vt_stats.suspicious == 2
        assert vt.reputation == -15

    def test_domain_lookup_success(self):
        iocs = _make_iocs(("evil-c2.example.com", IOCType.DOMAIN))
        with _PatchedClient({"domains": _vt_resp(malicious=25, harmless=5)}):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT")

        vt = bundle.virustotal[0]
        assert vt.ioc_type == "domain"
        assert vt.vt_stats.malicious == 25
        assert bundle.abuseipdb == []  # domains don't go to AbuseIPDB

    def test_hash_lookup_success(self):
        sha256 = "a" * 64
        iocs = _make_iocs((sha256, IOCType.HASH))
        with _PatchedClient({"files": _vt_resp(malicious=60, suspicious=5, harmless=0)}):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT")

        vt = bundle.virustotal[0]
        assert vt.ioc_type == "hash"
        assert vt.vt_stats.malicious == 60
        assert bundle.abuseipdb == []  # hashes don't go to AbuseIPDB

    def test_http_404_returns_error_not_raises(self):
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _error_resp(404),
            "abuseipdb": _abuse_resp(),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        vt = bundle.virustotal[0]
        assert vt.error == "HTTP 404"
        assert vt.vt_stats is None
        assert vt.offline is False

    def test_http_429_rate_limit_returns_error(self):
        iocs = _make_iocs(("evil.com", IOCType.DOMAIN))
        with _PatchedClient({"domains": _error_resp(429)}):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT")

        assert bundle.virustotal[0].error == "HTTP 429"

    def test_network_timeout_returns_error_not_raises(self):
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": httpx.ConnectTimeout("VT timed out"),
            "abuseipdb": _abuse_resp(),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        vt = bundle.virustotal[0]
        assert vt.error is not None
        assert "Network error" in vt.error

    def test_network_error_returns_error_not_raises(self):
        iocs = _make_iocs(("evil.com", IOCType.DOMAIN))
        with _PatchedClient({"domains": httpx.NetworkError("connection refused")}):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT")

        assert "Network error" in bundle.virustotal[0].error

    def test_multiple_ioc_types_all_enriched(self):
        iocs = _make_iocs(
            ("1.2.3.4", IOCType.IP),
            ("evil.com", IOCType.DOMAIN),
            ("b" * 64, IOCType.HASH),
        )
        with _PatchedClient({
            "ip_addresses": _vt_resp(malicious=1),
            "domains": _vt_resp(malicious=2),
            "files": _vt_resp(malicious=3),
            "abuseipdb": _abuse_resp(score=50),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        assert len(bundle.virustotal) == 3
        assert len(bundle.abuseipdb) == 1  # only the IP


# ===========================================================================
# ABUSEIPDB — MOCKED HTTP
# ===========================================================================


class TestAbuseIPDBMocked:
    def test_ip_lookup_success(self):
        iocs = _make_iocs(("91.108.56.100", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _vt_resp(),
            "abuseipdb": _abuse_resp(score=85, reports=42, isp="Telegram", country="NL"),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        abuse = bundle.abuseipdb[0]
        assert abuse.offline is False
        assert abuse.error is None
        assert abuse.abuse_confidence_score == 85
        assert abuse.total_reports == 42
        assert abuse.isp == "Telegram"
        assert abuse.country_code == "NL"

    def test_http_403_returns_error_not_raises(self):
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _vt_resp(),
            "abuseipdb": _error_resp(403),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        assert bundle.abuseipdb[0].error == "HTTP 403"

    def test_timeout_returns_error_not_raises(self):
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _vt_resp(),
            "abuseipdb": httpx.ReadTimeout("AbuseIPDB timed out"),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        assert bundle.abuseipdb[0].error is not None
        assert "Network error" in bundle.abuseipdb[0].error

    def test_zero_score_trusted_ip(self):
        """Score=0 / reports=0 for a clean IP should parse without error."""
        iocs = _make_iocs(("8.8.8.8", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _vt_resp(),
            "abuseipdb": _abuse_resp(score=0, reports=0, isp="Google LLC", country="US"),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        abuse = bundle.abuseipdb[0]
        assert abuse.abuse_confidence_score == 0
        assert abuse.isp == "Google LLC"


# ===========================================================================
# INTEGRATION / ROUTING
# ===========================================================================


class TestEnrichmentIntegration:
    def test_domain_has_no_abuseipdb_entry(self):
        iocs = _make_iocs(("malicious.com", IOCType.DOMAIN))
        with _PatchedClient({"domains": _vt_resp(malicious=5)}):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        assert len(bundle.abuseipdb) == 0

    def test_hash_has_no_abuseipdb_entry(self):
        iocs = _make_iocs(("c" * 64, IOCType.HASH))
        with _PatchedClient({"files": _vt_resp(malicious=70)}):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        assert len(bundle.abuseipdb) == 0

    def test_mixed_offline_and_live(self):
        """VT key set but AbuseIPDB absent → VT live, AbuseIPDB offline."""
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        with _PatchedClient({"ip_addresses": _vt_resp(malicious=3)}):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="")

        assert bundle.virustotal[0].offline is False
        assert bundle.virustotal[0].vt_stats.malicious == 3
        assert bundle.abuseipdb[0].offline is True

    def test_env_var_fallback(self, monkeypatch):
        """Keys from env vars are used when keyword arguments are empty strings."""
        monkeypatch.setenv("VT_API_KEY", "ENV_VT_KEY")
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "ENV_ABUSE_KEY")

        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _vt_resp(),
            "abuseipdb": _abuse_resp(),
        }):
            bundle = enrich_iocs(iocs)  # no key kwargs

        assert bundle.virustotal[0].offline is False
        assert bundle.abuseipdb[0].offline is False

    def test_env_var_not_used_when_kwarg_supplied(self, monkeypatch):
        """An explicit empty kwarg should NOT fall through to env var key."""
        monkeypatch.setenv("VT_API_KEY", "SHOULD_NOT_BE_USED")
        iocs = _make_iocs(("evil.com", IOCType.DOMAIN))
        # Passing vt_api_key="" explicitly should disable live lookup.
        bundle = enrich_iocs(iocs, vt_api_key="")
        assert bundle.virustotal[0].offline is True

    def test_vt_error_does_not_affect_abuseipdb(self):
        """An HTTP error from VT should not suppress the AbuseIPDB result."""
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _error_resp(503),
            "abuseipdb": _abuse_resp(score=90),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        assert bundle.virustotal[0].error == "HTTP 503"
        assert bundle.abuseipdb[0].abuse_confidence_score == 90
        assert bundle.abuseipdb[0].error is None

    def test_abuseipdb_error_does_not_affect_vt(self):
        """An HTTP error from AbuseIPDB should not suppress the VT result."""
        iocs = _make_iocs(("10.0.0.1", IOCType.IP))
        with _PatchedClient({
            "ip_addresses": _vt_resp(malicious=7),
            "abuseipdb": _error_resp(429),
        }):
            bundle = enrich_iocs(iocs, vt_api_key="FAKE_VT", abuseipdb_api_key="FAKE_ABUSE")

        assert bundle.virustotal[0].vt_stats.malicious == 7
        assert bundle.virustotal[0].error is None
        assert bundle.abuseipdb[0].error == "HTTP 429"
