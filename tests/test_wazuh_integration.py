"""The Wazuh-side integration script signs requests the API accepts."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import time
from pathlib import Path
from unittest.mock import patch

from app.security import sign_payload

SCRIPT = Path(__file__).resolve().parent.parent / "integrations" / "wazuh" / "custom-wardvane"
SECRET = "s" * 40


def _load():
    loader = importlib.machinery.SourceFileLoader("custom_wardvane", str(SCRIPT))
    spec = importlib.util.spec_from_loader("custom_wardvane", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_signature_matches_server_algorithm():
    mod = _load()
    req = mod.build_request({"id": "1.2", "rule": {"level": 10}}, SECRET, "http://wardvane/webhook/wazuh", now=1_700_000_000)
    headers = {k.lower(): v for k, v in req.header_items()}
    assert headers["x-wardvane-timestamp"] == "1700000000"
    assert headers["x-wardvane-signature"] == sign_payload(SECRET, req.data, 1_700_000_000)
    assert req.get_method() == "POST" and json.loads(req.data)["id"] == "1.2"


def test_main_posts_signed_alert(tmp_path):
    mod = _load()
    alert_file = tmp_path / "alert.json"
    alert_file.write_text(json.dumps({"id": "9.9", "agent": {"name": "h"}}))
    sent = {}

    class _Resp:
        status = 202
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake_urlopen(req, timeout):
        sent["req"] = req
        return _Resp()

    with patch.object(mod.urllib.request, "urlopen", fake_urlopen), patch.object(mod, "LOG_FILE", str(tmp_path / "log")):
        rc = mod.main(["custom-wardvane", str(alert_file), SECRET, "http://wardvane/webhook/wazuh"])
    assert rc == 0
    req = sent["req"]
    ts = int(dict(req.header_items())["X-wardvane-timestamp"])
    assert abs(ts - time.time()) < 5
    assert dict(req.header_items())["X-wardvane-signature"] == sign_payload(SECRET, req.data, ts)


def test_refuses_short_secret(tmp_path):
    mod = _load()
    with patch.object(mod, "LOG_FILE", str(tmp_path / "log")):
        assert mod.main(["custom-wardvane", "x", "short", "http://wardvane"]) == 2
    assert "shorter than 24" in (tmp_path / "log").read_text()
