#!/usr/bin/env python3
"""
Atomic Red Team / Wazuh alert simulator for Wardvane.

Sends a set of realistic Wazuh-format JSON alerts to POST /webhook/wazuh.
Use this to test the webhook endpoint without a live Wazuh deployment.

Alerts are signed with WARDVANE_WEBHOOK_SECRET (from the environment) exactly
like the real Wazuh integration, so load .env first:  set -a; source .env; set +a

Usage:
    python scripts/simulate_wazuh_alerts.py
    python scripts/simulate_wazuh_alerts.py --url http://localhost:8000
    python scripts/simulate_wazuh_alerts.py --url http://localhost:8000 --case encoded-powershell
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from typing import Any

# ---------------------------------------------------------------------------
# Sample alert payloads (Wazuh 4.x format)
# ---------------------------------------------------------------------------

_ALERTS: dict[str, dict[str, Any]] = {

    "encoded-powershell": {
        "id": "1706887123.11001",
        "timestamp": "2026-11-27T15:23:11.000+0000",
        "rule": {
            "level": 14,
            "description": "Windows Powershell - Base64 encoded command line (T1059.001)",
            "id": "92010",
            "groups": ["windows", "powershell", "attack", "T1059"],
            "mitre": {
                "id": ["T1059.001"],
                "tactic": ["Execution"],
                "technique": ["Command and Scripting Interpreter: PowerShell"],
            },
        },
        "agent": {"id": "007", "name": "WORKSTATION-15", "ip": "10.0.10.15"},
        "manager": {"name": "wazuh-manager"},
        "data": {
            "win": {
                "system": {"eventID": "1", "computer": "WORKSTATION-15", "providerName": "Microsoft-Windows-Sysmon"},
                "eventdata": {
                    "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "commandLine": "powershell.exe -NoP -NonI -W Hidden -Exec Bypass -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                    "user": "CORP\\charlie.davis",
                    "hashes": "SHA256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                },
            }
        },
        "location": "EventChannel",
        "full_log": "ProcessCreate: Image: powershell.exe CommandLine: powershell.exe -enc JABjAD0A...",
    },

    "lsass-dump": {
        "id": "1706887456.22002",
        "timestamp": "2026-11-27T16:02:44.000+0000",
        "rule": {
            "level": 15,
            "description": "LSASS memory read access - possible credential dumping (T1003.001)",
            "id": "92210",
            "groups": ["windows", "sysmon", "attack", "T1003"],
            "mitre": {
                "id": ["T1003.001"],
                "tactic": ["Credential Access"],
                "technique": ["OS Credential Dumping: LSASS Memory"],
            },
        },
        "agent": {"id": "002", "name": "DC-01", "ip": "10.0.1.5"},
        "manager": {"name": "wazuh-manager"},
        "data": {
            "win": {
                "system": {"eventID": "10", "computer": "DC-01"},
                "eventdata": {
                    "sourceImage": "C:\\Windows\\Temp\\procdump64.exe",
                    "targetImage": "C:\\Windows\\System32\\lsass.exe",
                    "grantedAccess": "0x1fffff",
                    "callTrace": "ntdll.dll+0x9b0a0|KERNELBASE.dll+0x2847c|procdump64.exe+0x12345",
                    "user": "CORP\\adminservice",
                },
            }
        },
        "location": "EventChannel",
        "full_log": "ProcessAccess SourceImage: procdump64.exe TargetImage: lsass.exe GrantedAccess: 0x1fffff",
    },

    "c2-beaconing": {
        "id": "1706888000.33003",
        "timestamp": "2026-11-27T19:00:00.000+0000",
        "rule": {
            "level": 12,
            "description": "Possible C2 beaconing to low-reputation domain (T1071.001)",
            "id": "87520",
            "groups": ["web", "proxy", "attack", "T1071"],
            "mitre": {
                "id": ["T1071.001"],
                "tactic": ["Command and Control"],
                "technique": ["Application Layer Protocol: Web Protocols"],
            },
        },
        "agent": {"id": "009", "name": "WORKSTATION-55", "ip": "10.0.10.55"},
        "manager": {"name": "wazuh-manager"},
        "data": {
            "srcip": "10.0.10.55",
            "dstip": "91.108.4.200",
            "url": "http://xk3mz9pq.randombeacon.net/update?id=a4f7c2d1&seq=42",
            "method": "GET",
            "status_code": "200",
            "bytes": "384",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:91.0)",
        },
        "location": "proxy",
        "full_log": "GET http://xk3mz9pq.randombeacon.net/update?id=a4f7c2d1&seq=42 200 384",
    },

    "brute-force": {
        "id": "1706889000.44004",
        "timestamp": "2026-11-27T18:30:00.000+0000",
        "rule": {
            "level": 10,
            "description": "SSH brute force attempt from Tor exit node (T1110)",
            "id": "5760",
            "groups": ["syslog", "sshd", "authentication_failures", "attack"],
            "mitre": {
                "id": ["T1110"],
                "tactic": ["Credential Access"],
                "technique": ["Brute Force"],
            },
        },
        "agent": {"id": "003", "name": "ssh-gateway", "ip": "203.0.113.10"},
        "manager": {"name": "wazuh-manager"},
        "data": {
            "srcip": "185.220.101.5",
            "dstip": "203.0.113.10",
            "dstport": "22",
            "protocol": "tcp",
            "failure_count": "547",
        },
        "location": "/var/log/auth.log",
        "full_log": "sshd: Failed password for invalid user root from 185.220.101.5 port 44532 ssh2 (x547)",
    },

    "scheduled-task": {
        "id": "1706890000.55005",
        "timestamp": "2026-11-27T17:11:22.000+0000",
        "rule": {
            "level": 12,
            "description": "Suspicious scheduled task creation via schtasks (T1053.005)",
            "id": "92310",
            "groups": ["windows", "sysmon", "attack", "T1053"],
            "mitre": {
                "id": ["T1053.005"],
                "tactic": ["Persistence", "Execution"],
                "technique": ["Scheduled Task/Job: Scheduled Task"],
            },
        },
        "agent": {"id": "008", "name": "WORKSTATION-33", "ip": "10.0.10.33"},
        "manager": {"name": "wazuh-manager"},
        "data": {
            "win": {
                "system": {"eventID": "1", "computer": "WORKSTATION-33"},
                "eventdata": {
                    "image": "C:\\Windows\\System32\\schtasks.exe",
                    "commandLine": "schtasks.exe /create /f /tn \"\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan\" /tr \"C:\\Users\\frank.miller\\AppData\\Roaming\\update\\winupdate.exe\" /sc minute /mo 15 /ru SYSTEM",
                    "parentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "user": "CORP\\frank.miller",
                },
            }
        },
        "location": "EventChannel",
        "full_log": "ProcessCreate: schtasks.exe /create /f /tn ...\\Schedule Scan /tr ...\\winupdate.exe",
    },
}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def _signature_headers(body: bytes) -> dict:
    """Sign like the real Wazuh integration (integrations/wazuh/custom-wardvane)."""
    import hashlib
    import hmac
    import os
    import time

    secret = os.environ.get("WARDVANE_WEBHOOK_SECRET", "")
    if not secret:
        return {}
    ts = int(time.time())
    mac = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256)
    return {"X-Wardvane-Timestamp": str(ts), "X-Wardvane-Signature": f"sha256={mac.hexdigest()}"}


def send_alert(url: str, alert: dict, case_name: str) -> None:
    endpoint = f"{url.rstrip('/')}/webhook/wazuh"
    body = json.dumps(alert).encode()
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json", **_signature_headers(body)},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            result = json.loads(resp.read())
            print(f"  [{case_name}] job_id={result.get('job_id')} "
                  f"severity={result.get('severity')} "
                  f"status={result.get('status')}")
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode()[:200]
        print(f"  [{case_name}] HTTP {exc.code}: {body_text}", file=sys.stderr)
    except Exception as exc:
        print(f"  [{case_name}] ERROR: {exc}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulate Wazuh alerts against Wardvane")
    parser.add_argument("--url", default="http://localhost:8000", help="Wardvane API base URL")
    parser.add_argument("--case", choices=list(_ALERTS), help="Send a single case; omit for all")
    args = parser.parse_args()

    cases = {args.case: _ALERTS[args.case]} if args.case else _ALERTS

    print(f"Sending {len(cases)} alert(s) to {args.url}/webhook/wazuh ...")
    for name, alert in cases.items():
        send_alert(args.url, alert, name)
        time.sleep(0.5)
    print("Done.")


if __name__ == "__main__":
    main()
