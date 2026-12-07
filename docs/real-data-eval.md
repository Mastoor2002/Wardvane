# Real-data evaluation

Wardvane and three baselines on 60 real Windows process-creation events: 30 attacks and 30
background events from the [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)
atomic recordings (MIT license). Built by `eval/build_otrf_dataset.py`; every label was
also read by hand (see *How the labels were made*).

| System | Attacks caught | False alarms on benign | Accuracy |
|---|---|---|---|
| Always "malicious" | 30/30 | 30/30 | 50% |
| SigmaHQ core (high/critical), 558 rules | 15/30 | 0/30 | 75% |
| SigmaHQ all rules (medium+), 1297 rules | 24/30 | 0/30 | 90% |
| Wardvane (Gemini, medium thinking) | 29/30 | 0/30 | 98% |

Wardvane only: ATT&CK technique family right on 21/30 attacks (exact technique 11/30); its generated Sigma rule fires on the event it was written for in 30/30 attacks; verifier gate passed 60/60; 0 errors; cost $4.47.

## Wardvane next to SigmaHQ, not instead of it

Together they catch **30/30** attacks.

- Caught by Wardvane, missed by every SigmaHQ rule: OTRF-MAL-013, OTRF-MAL-015, OTRF-MAL-016, OTRF-MAL-021, OTRF-MAL-024, OTRF-MAL-029
- Caught by SigmaHQ, missed by Wardvane: OTRF-MAL-002
- Missed by both: none

## Attacks Wardvane called benign

| Alert | Severity | Simulation | Command line |
|---|---|---|---|
| OTRF-MAL-002 | low | Internet Explorer Version Discovery | `reg  query "HKEY_LOCAL_MACHINE\Software\Microsoft\Internet Explorer" /v svcVersion` |

## How the labels were made

- **Attacks.** Each OTRF recording's metadata lists the commands the operator typed
  (`adversary_view`). The attack event is the Sysmon EventID 1 whose command line covers at
  least 60% of one command's distinctive tokens; its technique is the recording's ATT&CK mapping.
  38 of 113 recordings yield one. Most of the rest are Empire/Covenant actions that run inside
  the implant and start no process, so process-creation logs genuinely do not show them. A
  fixed-seed sample of 30, one per technique first (29 techniques).
- **Benign.** Process events from the same recordings outside the attack: not in the attack's
  process tree or the operator's logon session, not started under a remote-execution host
  (PsExec, WinRM, WMI), sharing no distinctive token with an operator command. Deduplicated,
  then a fixed-seed sample of 30. One event was removed by hand after reading it (a .NET
  compile under the Exchange web worker in the ProxyLogon recording: likely the webshell).
- **Hand check.** All 60 events were read; three "benign" events the first rules let through
  (PsExec's service, a child of the attacker's `reg.exe`, a WinRM session) led to the
  remote-execution and tool-child rules above.
- **Masking.** Atomic Red Team writes its own name and ATT&CK ids into paths; real attackers do
  not, so both are masked in what the model sees.

## Caveats

- **The benign set is easy.** It is the machine's own background noise (services, search,
  Edge, Office). Not one SigmaHQ rule fires on it. The hard benign cases in a real SOC are
  admin activity that looks like an attack; this set does not measure those.
- **One event per attack, process creation only.** A real alert often carries more context;
  attacks visible only in other event types are not in the set.
- **Both sides may have seen the data.** SigmaHQ rules are often tested on public recordings;
  Gemini may have seen OTRF and Atomic Red Team in training. Lab names (`theshire.local`,
  `MORDORDC`) appear in benign and attack events alike, so recognising the lab is no shortcut.
- **Small sample.** 30 + 30 events: one more or one fewer catch moves a rate by about 3 points.

Reproduce: `eval/fetch_external.sh`, `python -m eval.build_otrf_dataset`,
`python -m eval.sigmahq_baseline --ruleset core` and `--ruleset all`,
`python -m eval.run_eval --dataset eval/dataset_otrf.json --levels medium --budget-usd 5`,
then `python -m eval.real_data_report --results eval/results_otrf_gemini_20261207.json`.
