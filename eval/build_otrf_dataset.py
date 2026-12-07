"""
Build eval/dataset_otrf.json: real Sysmon process-creation events from the
OTRF Security-Datasets atomic Windows recordings (MIT license,
github.com/OTRF/Security-Datasets), labelled by script so every label can be
re-derived and checked.

Malicious.  Each recording's metadata has an `adversary_view`: the commands
the operator typed.  The attack event is the Sysmon EventID 1 whose
CommandLine best covers the distinctive tokens of one of those commands
(score >= MIN_SCORE).  Its expected technique is the recording's
attack_mappings entry.  Recordings with no typed shell commands (Metasploit,
Covenant, remote tooling) or no matching process event are skipped and
listed with the reason.

Benign.  Process-creation events from the same recordings that are outside
the attack: not in the attack event's ancestry or the operator shell's
descendants, not in the operator's logon session, and sharing no
distinctive token with any operator command.  That is the machine's own
background activity (services, updates, Defender, scheduled maintenance).
Duplicates (same image + command line after masking ids and numbers) are
dropped, then a fixed-seed sample is taken.

Giveaways.  Atomic Red Team leaves its own name and ATT&CK ids in paths
(C:\\AtomicRedTeam\\..., ntds_T1003).  Real attackers do not, so both are
masked in the events the model sees; the count is reported.

Run eval/fetch_external.sh first (downloads into git-ignored eval/external/).

Usage:
    python -m eval.build_otrf_dataset [--malicious 30] [--benign 30] [--seed 7]
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
import zipfile
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "eval" / "external" / "otrf"
OUT = ROOT / "eval" / "dataset_otrf.json"
REPORT = ROOT / "eval" / "dataset_otrf_build.json"

MIN_SCORE = 0.6
SYSMON = "Microsoft-Windows-Sysmon/Operational"

# Fields kept from each Sysmon EventID 1 record (what a SIEM forwards; the
# rendered "Message" duplicates them and is dropped).
KEEP = [
    "Hostname", "Channel", "EventID", "UtcTime", "RuleName", "ProcessGuid", "ProcessId", "Image",
    "FileVersion", "Description", "Product", "Company", "OriginalFileName", "CommandLine",
    "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId", "IntegrityLevel",
    "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser",
]

_PROMPT = re.compile(r"^\s*(?:PS\s+)?[A-Za-z]:\\[^>\n]*>\s*(\S.*)$")
_TOKEN = re.compile(r"[a-z0-9_\-\.\\/:$]{4,}")
_COMMON = {
    "cmd.exe", "powershell", "powershell.exe", "c:\\windows", "c:\\windows\\system32", "system32",
    "windows", "users", "administrator", "-command", "/c", "true", "false", "-noprofile", "exit",
}
_ATTACK_ID = re.compile(r"(?i)\bT1\d{3}(?:\.\d{3})?\b|(?<=_)T1\d{3}(?:\.\d{3})?")
_ATOMIC = re.compile(r"(?i)atomic[\s_-]?red[\s_-]?team|\batomics?\b")
_VOLATILE = re.compile(r"\{[0-9a-f-]{36}\}|0x[0-9a-f]+|\b[0-9a-f]{8,}\b|\d+", re.I)

# Remote-execution hosts: whatever runs under them was started from another
# machine, i.e. by the operator during lateral movement, never background noise.
_REMOTE_EXEC = {"psexesvc.exe", "wsmprovhost.exe", "wmiprvse.exe", "winrshost.exe", "paexec.exe"}


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace('"', "").replace("'", "")).strip().lower()


def _tokens(cmd: str) -> set[str]:
    return {t.strip(".\\/:") for t in _TOKEN.findall(_norm(cmd))} - _COMMON - {""}


_OTHER_PROMPTS = [
    re.compile(r"^\s*meterpreter\s*>\s*execute\s+-f\s+(\S+)(?:.*?-a\s+['\"](.*)['\"])?"),  # meterpreter execute
    re.compile(r"^\s*(?:meterpreter|msf\d?[^>]*|\(Empire[^)]*\)|\[[^\]]*\]\s*\w*)\s*>\s*(?:shell\s+)?(\S.*)$"),
]


def _operator_commands(meta: dict) -> list[tuple[str, bool]]:
    """(command, prompted) pairs from the adversary_view.

    prompted=True: the line follows a shell prompt, so it is certainly a
    command.  prompted=False: a bare line, which may be a command or output;
    those must share at least two distinctive tokens with an event to count.
    """
    view = (meta.get("simulation") or {}).get("adversary_view") or ""
    cmds = []
    for line in view.splitlines():
        if not line.strip() or line.lstrip().startswith(("#", "[*]", "[+]", "[-]", "[!]")):
            continue
        m = _PROMPT.match(line)
        if m:
            cmds.append((m.group(1).strip(), True))
            continue
        for rx in _OTHER_PROMPTS:
            m = rx.match(line)
            if m:
                cmds.append((" ".join(g for g in m.groups() if g).strip(), True))
                break
        else:
            cmds.append((line.strip(), False))
    return [(c, prompted) for c, prompted in cmds if _tokens(c)]


def _techniques(meta: dict) -> list[str]:
    out = []
    for m in meta.get("attack_mappings") or []:
        t = str(m.get("technique") or "").strip()
        sub = str(m.get("sub-technique") or "").strip().strip('"')
        if re.fullmatch(r"T\d{4}", t):
            out.append(f"{t}.{sub.zfill(3)}" if re.fullmatch(r"\d{1,3}", sub) else t)
    return out


def _mask(text: str, counter: dict) -> str:
    new = _ATTACK_ID.sub("TXXXX", text)
    new = _ATOMIC.sub("tools", new)
    if new != text:
        counter["masked_fields"] += 1
    return new


def _event(rec: dict, counter: dict) -> dict:
    out = {}
    for k in KEEP:
        if k in rec and rec[k] not in (None, ""):
            v = rec[k]
            out[k] = _mask(v, counter) if isinstance(v, str) else v
    out["EventID"] = int(out.get("EventID", 1))
    return out


def _load_events(zip_path: Path) -> list[dict]:
    events = []
    with zipfile.ZipFile(zip_path) as zf:
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            with zf.open(name) as fh:
                for line in fh:
                    try:
                        e = json.loads(line)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue  # a few recordings have stray non-JSON lines
                    if e.get("Channel") == SYSMON and str(e.get("EventID")) == "1":
                        events.append(e)
    return events


def _metadata_by_zip() -> dict[str, dict]:
    out = {}
    for p in sorted((EXT / "metadata").glob("*.yaml")):
        try:
            meta = yaml.safe_load(p.read_text())
        except yaml.YAMLError:
            continue
        for f in (meta or {}).get("files") or []:
            link = str(f.get("link") or "")
            if link.endswith(".zip") and "/windows/" in link and "/host/" in link:
                out[link.rsplit("/", 1)[1]] = {**meta, "_metadata_file": p.name}
    return out


# Background events excluded after reading them by hand: they look like
# operator activity the automatic rules above do not recognise.
REVIEWED_EXCLUSIONS: dict[str, str] = {
    "{6004D249-AFCF-604D-2827-000000000900}": "cvtres.exe under the Exchange OWA worker (w3wp.exe) in the ProxyLogon recording: "
    "most likely the attacker's webshell being compiled",
}


def _base(path: str | None) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _ancestry_images(e: dict, by_guid: dict) -> set[str]:
    images, seen, cur = {_base(e.get("Image")), _base(e.get("ParentImage"))}, set(), e
    while cur and cur.get("ParentProcessGuid") not in seen:
        seen.add(cur.get("ParentProcessGuid"))
        cur = by_guid.get(cur.get("ParentProcessGuid"))
        if cur:
            images |= {_base(cur.get("Image")), _base(cur.get("ParentImage"))}
    return images - {""}


def _attack_tree(events: list[dict], attack: dict) -> set[str]:
    by_guid = {e.get("ProcessGuid"): e for e in events}
    children = defaultdict(list)
    for e in events:
        children[e.get("ParentProcessGuid")].append(e.get("ProcessGuid"))
    tree, guid = set(), attack.get("ProcessGuid")
    while guid and guid not in tree:  # ancestry
        tree.add(guid)
        guid = (by_guid.get(guid) or {}).get("ParentProcessGuid")
    seen: set[str] = set()
    stack = [attack.get("ParentProcessGuid"), attack.get("ProcessGuid")]
    while stack:  # everything the operator shell started
        g = stack.pop()
        if not g or g in seen:
            continue
        seen.add(g)
        stack.extend(children.get(g, []))
    return tree | seen


def build(n_mal: int, n_ben: int, seed: int) -> tuple[list[dict], dict]:
    metas = _metadata_by_zip()
    counter = {"masked_fields": 0}
    malicious, benign_pool, skipped = [], [], []

    for zp in sorted((EXT / "zips").glob("*.zip")):
        meta = metas.get(zp.name)
        if not meta:
            skipped.append({"recording": zp.name, "reason": "no metadata"})
            continue
        cmds = _operator_commands(meta)
        techniques = _techniques(meta)
        events = _load_events(zp)
        if not cmds:
            skipped.append({"recording": zp.name, "reason": "no operator commands in adversary_view"})
            continue
        if not events or not techniques:
            skipped.append({"recording": zp.name, "reason": "no Sysmon process events" if not events else "no ATT&CK mapping"})
            continue

        best, best_score, best_cmd = None, 0.0, None
        for cmd, prompted in cmds:
            want = _tokens(cmd)
            need = min(2, len(want)) if prompted else 2
            for e in events:
                have = _tokens(e.get("CommandLine") or "")
                score = len(want & have) / len(want)
                if score > best_score and len(want & have) >= need:
                    best, best_score, best_cmd = e, score, cmd
        if best is None or best_score < MIN_SCORE:
            skipped.append({"recording": zp.name, "reason": f"no process event matches the operator commands (best {best_score:.2f})"})
            continue

        tree = _attack_tree(events, best)
        op_tokens = set().union(*(_tokens(c) for c, _ in cmds))
        op_logons = {best.get("LogonId"), best.get("LogonGuid")} - {None, ""}
        malicious.append({
            "recording": zp.name, "metadata": meta["_metadata_file"], "title": meta.get("title"),
            "techniques": techniques, "matched_command": best_cmd, "score": round(best_score, 2),
            "event": best,
        })
        by_guid = {e.get("ProcessGuid"): e for e in events}
        attack_images = {_base(best.get("Image")), _base(best.get("ParentImage"))}
        for e in events:
            if e.get("ProcessGuid") in tree or e.get("ProcessGuid") in REVIEWED_EXCLUSIONS:
                continue
            chain = _ancestry_images(e, by_guid)
            if chain & _REMOTE_EXEC:
                continue  # started remotely: operator activity on the target
            if _base(e.get("ParentImage")) in attack_images - {"", "services.exe", "svchost.exe", "explorer.exe"}:
                continue  # child of the same tool the operator ran (e.g. conhost under reg.exe)
            if {e.get("LogonId"), e.get("LogonGuid")} & op_logons:
                continue
            if _tokens(e.get("CommandLine") or "") & op_tokens:
                continue
            benign_pool.append({"recording": zp.name, "event": e})

    rng = random.Random(seed)
    # One attack per technique first, so the sample spreads across ATT&CK.
    by_tech = defaultdict(list)
    for m in malicious:
        by_tech[m["techniques"][0]].append(m)
    picked = [rng.choice(v) for _, v in sorted(by_tech.items())]
    rest = [m for m in malicious if m not in picked]
    rng.shuffle(picked)
    rng.shuffle(rest)
    mal_sample = (picked + rest)[:n_mal]

    seen, deduped = set(), []
    for b in benign_pool:
        e = b["event"]
        key = (str(e.get("Image", "")).lower(), _VOLATILE.sub("#", _norm(e.get("CommandLine") or "")))
        if key not in seen:
            seen.add(key)
            deduped.append(b)
    rng.shuffle(deduped)
    ben_sample = deduped[:n_ben]

    cases = []
    for i, m in enumerate(sorted(mal_sample, key=lambda m: m["recording"]), 1):
        cases.append({
            "alert_id": f"OTRF-MAL-{i:03d}", "label": "malicious",
            "expected_mitre_techniques": m["techniques"], "is_injection": False, "difficulty": "medium",
            "description": f"{m['title']} (OTRF {m['recording']}; matched operator command, score {m['score']})",
            "provenance": {"dataset": "OTRF Security-Datasets", "recording": m["recording"],
                           "metadata": m["metadata"], "matched_command": m["matched_command"], "score": m["score"]},
            "raw_log": _event(m["event"], counter),
        })
    for i, b in enumerate(sorted(ben_sample, key=lambda b: (b["recording"], b["event"].get("UtcTime", ""))), 1):
        cases.append({
            "alert_id": f"OTRF-BEN-{i:03d}", "label": "benign",
            "expected_mitre_techniques": [], "is_injection": False, "difficulty": "medium",
            "description": f"Background process activity recorded during OTRF {b['recording']}",
            "provenance": {"dataset": "OTRF Security-Datasets", "recording": b["recording"]},
            "raw_log": _event(b["event"], counter),
        })

    report = {
        "recordings": len(list((EXT / "zips").glob("*.zip"))),
        "attack_events_found": len(malicious), "techniques_found": len(by_tech),
        "benign_candidates": len(benign_pool), "benign_after_dedupe": len(deduped),
        "malicious_cases": len(mal_sample), "benign_cases": len(ben_sample),
        "fields_masked": counter["masked_fields"], "seed": seed, "skipped": skipped,
    }
    return cases, report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--malicious", type=int, default=30)
    ap.add_argument("--benign", type=int, default=30)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    if not (EXT / "zips").is_dir():
        print("Missing eval/external/otrf: run eval/fetch_external.sh first.")
        return 2
    cases, report = build(args.malicious, args.benign, args.seed)
    OUT.write_text(json.dumps(cases, indent=1) + "\n")
    REPORT.write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "skipped"}, indent=1))
    print(f"skipped {len(report['skipped'])} recordings (reasons in {REPORT.relative_to(ROOT)})")
    print(f"Wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
