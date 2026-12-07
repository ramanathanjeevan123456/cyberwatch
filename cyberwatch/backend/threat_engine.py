"""
Threat detection engine — heuristic rules applied to live process snapshots.
Returns a list of ThreatAlert objects for any process that matches a rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

# ── Threat levels ─────────────────────────────────────────────────────────────
CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"

# ── Known-bad process names (lowercase) ─────────────────────────────────────
KNOWN_MALWARE_NAMES: set[str] = {
    "mimikatz", "meterpreter", "metasploit", "netcat", "nc.exe",
    "psexec", "pwdump", "fgdump", "wce.exe", "gsecdump",
    "cobalt", "cobaltstrike", "empire", "powersploit",
    "lazagne", "procdump", "lsass_dump", "keylogger",
    "cryptominer", "xmrig", "minerd", "cpuminer",
    "ransomware", "locker", "crypt0", "wncry",
    "njrat", "darkcomet", "quasar", "nanocore", "asyncrat",
}

# ── Suspicious name patterns (regex) ────────────────────────────────────────
SUSPICIOUS_PATTERNS: list[tuple[str, str, str]] = [
    # (pattern, severity, reason)
    (r"^cmd\.exe$",                   MEDIUM,   "Command shell spawned"),
    (r"^powershell(\.exe)?$",         MEDIUM,   "PowerShell process detected"),
    (r"^wscript(\.exe)?$",            HIGH,     "Windows Script Host running"),
    (r"^cscript(\.exe)?$",            HIGH,     "Windows Script Host (cscript) running"),
    (r"^mshta(\.exe)?$",              HIGH,     "MSHTA executing — common LOLBin"),
    (r"^regsvr32(\.exe)?$",           HIGH,     "regsvr32 — common LOLBin"),
    (r"^rundll32(\.exe)?$",           HIGH,     "rundll32 — common LOLBin"),
    (r"^certutil(\.exe)?$",           HIGH,     "certutil — can be used for download"),
    (r"^bitsadmin(\.exe)?$",          HIGH,     "bitsadmin — can be used for download"),
    (r"^wmic(\.exe)?$",               MEDIUM,   "WMIC — often used in attacks"),
    (r"^schtasks(\.exe)?$",           MEDIUM,   "Scheduled-task manipulation"),
    (r"^at\.exe$",                    MEDIUM,   "Legacy task scheduler"),
    (r"^net(\.exe)?$",                MEDIUM,   "net command — recon/lateral movement"),
    (r"^whoami(\.exe)?$",             LOW,      "User enumeration"),
    (r"^ipconfig(\.exe)?$",           LOW,      "Network enumeration"),
    (r"^nmap(\.exe)?$",               HIGH,     "Port scanner running"),
    (r"^wireshark(\.exe)?$",          MEDIUM,   "Packet capture tool running"),
    (r"^tcpdump$",                    MEDIUM,   "Packet capture (tcpdump)"),
    (r".*keylog.*",                   CRITICAL, "Possible keylogger process"),
    (r".*inject.*",                   HIGH,     "Process injection keyword"),
    (r".*dump.*",                     HIGH,     "Credential/memory dump keyword"),
    (r".*miner.*",                    HIGH,     "Crypto-miner keyword"),
    (r".*rat\b.*",                    HIGH,     "Remote Access Trojan keyword"),
    (r".*backdoor.*",                 CRITICAL, "Backdoor keyword in process name"),
    (r".*exploit.*",                  HIGH,     "Exploit keyword in process name"),
    (r"^python(3|w)?(\.exe)?$",       LOW,      "Python interpreter running"),
    (r"^node(\.exe)?$",               LOW,      "Node.js runtime running"),
]

# ── Resource-abuse thresholds ────────────────────────────────────────────────
CPU_HIGH_THRESHOLD    = 85.0   # %
MEM_HIGH_THRESHOLD_MB = 1500   # MB
TOO_MANY_CONNECTIONS  = 50     # open TCP connections per process

# ── Privileged port range (processes listening on these are suspicious) ───────
SUSPICIOUS_LISTEN_PORTS: set[int] = {
    4444, 1337, 31337, 8888, 9999, 6666, 5555, 7777,
    12345, 54321, 1234, 4321,
}


@dataclass
class ThreatAlert:
    pid:        int
    name:       str
    severity:   str
    reason:     str
    details:    Dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "pid":      self.pid,
            "name":     self.name,
            "severity": self.severity,
            "reason":   self.reason,
            "details":  self.details,
        }


def _name_lower(proc_info: dict) -> str:
    return (proc_info.get("name") or "").lower()


def _check_known_malware(proc: dict) -> Optional[ThreatAlert]:
    name = _name_lower(proc)
    if name in KNOWN_MALWARE_NAMES:
        return ThreatAlert(
            pid=proc["pid"], name=proc["name"],
            severity=CRITICAL,
            reason=f"Process name matches known malware: {name}",
        )
    return None


def _check_pattern_rules(proc: dict) -> Optional[ThreatAlert]:
    name = _name_lower(proc)
    for pattern, severity, reason in SUSPICIOUS_PATTERNS:
        if re.fullmatch(pattern, name, re.IGNORECASE):
            return ThreatAlert(
                pid=proc["pid"], name=proc["name"],
                severity=severity, reason=reason,
            )
    return None


def _check_cpu_spike(proc: dict) -> Optional[ThreatAlert]:
    # Skip System Idle Process (PID 0) — its CPU% reflects idle cores, not real usage
    if (proc.get("pid") or 0) <= 0:
        return None
    cpu = proc.get("cpu_percent", 0) or 0
    if cpu >= CPU_HIGH_THRESHOLD:
        return ThreatAlert(
            pid=proc["pid"], name=proc["name"],
            severity=HIGH,
            reason=f"Abnormally high CPU usage: {cpu:.1f}%",
            details={"cpu_percent": cpu},
        )
    return None


def _check_memory_spike(proc: dict) -> Optional[ThreatAlert]:
    mem_mb = (proc.get("memory_mb") or 0)
    if mem_mb >= MEM_HIGH_THRESHOLD_MB:
        return ThreatAlert(
            pid=proc["pid"], name=proc["name"],
            severity=MEDIUM,
            reason=f"High memory consumption: {mem_mb:.0f} MB",
            details={"memory_mb": mem_mb},
        )
    return None


def _check_connections(proc: dict) -> Optional[ThreatAlert]:
    conns = proc.get("connections") or []
    n = len(conns)
    if n >= TOO_MANY_CONNECTIONS:
        return ThreatAlert(
            pid=proc["pid"], name=proc["name"],
            severity=HIGH,
            reason=f"Unusually high number of open connections: {n}",
            details={"connection_count": n},
        )

    # Check for suspicious listen ports
    for c in conns:
        lport = c.get("lport") if isinstance(c, dict) else None
        if lport and lport in SUSPICIOUS_LISTEN_PORTS:
            return ThreatAlert(
                pid=proc["pid"], name=proc["name"],
                severity=CRITICAL,
                reason=f"Process listening on well-known attacker port: {lport}",
                details={"port": lport},
            )
    return None


# Windows system processes that legitimately run without a visible username
_WINDOWS_SYSTEM_PROCS: set[str] = {
    "system", "idle", "registry", "secure system", "memory compression",
    "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "lsaiso.exe", "winlogon.exe", "fontdrvhost.exe", "dwm.exe",
    "svchost.exe", "runtimebroker.exe", "spoolsv.exe", "taskhostw.exe",
    "sihost.exe", "ctfmon.exe", "conhost.exe", "dllhost.exe",
    "msdtc.exe", "vmmem", "wsl.exe", "wslhost.exe",
    "audiodg.exe", "sppsvc.exe", "searchindexer.exe", "wmiprvse.exe",
}


def _check_no_username(proc: dict) -> Optional[ThreatAlert]:
    """Processes running without a visible username can indicate privilege escalation.
    Skips well-known Windows system processes that legitimately lack a username."""
    username = proc.get("username") or ""
    name = _name_lower(proc)
    pid  = proc.get("pid", 0) or 0

    # Skip PID 0 (Idle) and PID 4 (System) and known system names
    if pid <= 4 or name in _WINDOWS_SYSTEM_PROCS:
        return None

    if not username:
        return ThreatAlert(
            pid=proc["pid"], name=proc["name"],
            severity=LOW,
            reason="Process running with no visible username (possible privilege escalation)",
        )
    return None


# ── Public API ────────────────────────────────────────────────────────────────

_RULE_CHECKS = [
    _check_known_malware,
    _check_pattern_rules,
    _check_cpu_spike,
    _check_memory_spike,
    _check_connections,
    _check_no_username,
]


def analyze_processes(processes: List[dict]) -> List[ThreatAlert]:
    """
    Run all heuristic checks over a list of process-info dicts.
    Returns one alert per process (the highest-severity finding wins).
    """
    severity_order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}
    alerts: List[ThreatAlert] = []

    for proc in processes:
        findings: List[ThreatAlert] = []
        for check in _RULE_CHECKS:
            result = check(proc)
            if result:
                findings.append(result)

        if findings:
            # Surface the most severe finding
            best = min(findings, key=lambda a: severity_order[a.severity])
            alerts.append(best)

    return alerts
