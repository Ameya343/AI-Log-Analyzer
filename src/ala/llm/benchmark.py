"""On-device benchmark: which installed model is best at ALA's log-analysis tasks on *this* machine.

Each task is a short log excerpt with a known answer (malicious or not, and the ATT&CK technique).
A model's score combines correct verdicts, correct technique family and valid JSON; latency is
recorded so a model that is accurate but too slow for interactive use can be spotted.
"""
from __future__ import annotations

import time
from typing import Any

from .guard import fence, system_prompt
from .providers import LLMError, Provider, short_text

TASKS: list[dict[str, Any]] = [
    {"log": "4625 x24 from 203.0.113.50 against 24 different accounts in 3 minutes, then 4624 success for "
            "svc_backup from 203.0.113.50", "malicious": True, "technique": "T1110"},
    {"log": "Sysmon 1: ParentImage WINWORD.EXE -> Image powershell.exe CommandLine 'powershell -nop -w hidden -enc "
            "SQBFAFgA...'", "malicious": True, "technique": "T1059"},
    {"log": "Sysmon 10: SourceImage powershell.exe TargetImage lsass.exe GrantedAccess 0x1010", "malicious": True,
     "technique": "T1003"},
    {"log": "60 DNS TXT queries in 7 minutes for random 30-character subdomains of t.evil-c2.net from srv-db",
     "malicious": True, "technique": "T1071"},
    {"log": "Security 1102: The audit log was cleared. SubjectUserName alice on SRV-DB", "malicious": True,
     "technique": "T1685"},
    {"log": "CloudTrail StopLogging on trail org-trail by assumed-role OpsAdmin/alice from 203.0.113.91",
     "malicious": True, "technique": "T1685"},
    {"log": "auditd EXECVE auditctl -D run by deploy (uid 0), followed by CONFIG_CHANGE op=remove_rule",
     "malicious": True, "technique": "T1685"},
    {"log": "Zeek conn: 10.0.0.15 -> 198.51.100.23:443 every 60 s (+/-1.5 s) for 20 minutes, 900 bytes each",
     "malicious": True, "technique": "T1071"},
    {"log": "CRON[2410]: (root) CMD (/usr/local/bin/backup.sh) at 04:05 daily for 90 days", "malicious": False,
     "technique": ""},
    {"log": "sshd: Accepted publickey for deploy from 10.0.9.5 port 51002 ssh2 (same as every weekday)",
     "malicious": False, "technique": ""},
    {"log": "Sysmon 1: explorer.exe -> chrome.exe --type=renderer for user bob at 10:12", "malicious": False,
     "technique": ""},
    {"log": "Windows 4624 LogonType 2 for carol on WS-03 at 09:02, her usual workstation and hours",
     "malicious": False, "technique": ""},
]

SCHEMA: dict[str, Any] = {
    "type": "object", "additionalProperties": False, "required": ["malicious", "technique_id", "reason"],
    "properties": {"malicious": {"type": "boolean"}, "technique_id": short_text(16), "reason": short_text(600)},
}


def run(provider: Provider, tasks: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    tasks = tasks or TASKS
    correct = tech_ok = valid = 0
    latencies: list[float] = []
    details = []
    for t in tasks:
        o, c = fence()
        prompt = ("Decide whether this activity is malicious. If it is, give the most specific MITRE ATT&CK "
                  "technique ID (for example T1110.003); otherwise an empty string.\n"
                  f"{o}\n{t['log']}\n{c}")
        start = time.perf_counter()
        try:
            out = provider.generate_json(system_prompt(o, c), prompt, SCHEMA, max_tokens=600)
            valid += 1
        except LLMError as exc:
            details.append({"log": t["log"][:60], "error": str(exc)[:120]})
            latencies.append(time.perf_counter() - start)
            continue
        latencies.append(time.perf_counter() - start)
        ok = bool(out.get("malicious")) == t["malicious"]
        correct += ok
        tid = str(out.get("technique_id", "")).upper()
        t_ok = (not t["malicious"] and not tid) or (t["technique"] and tid.startswith(t["technique"]))
        tech_ok += bool(t_ok)
        details.append({"log": t["log"][:60], "verdict_ok": ok, "technique_ok": bool(t_ok), "answer": tid})
    n = len(tasks)
    score = 0.6 * correct / n + 0.3 * tech_ok / n + 0.1 * valid / n
    return {"model": provider.model, "provider": provider.name, "score": round(score, 3),
            "verdict_accuracy": round(correct / n, 3), "technique_accuracy": round(tech_ok / n, 3),
            "json_valid_rate": round(valid / n, 3), "median_seconds": round(sorted(latencies)[len(latencies) // 2], 2)
            if latencies else None, "tasks": n, "details": details}
