"""
Process collector — thin wrapper around psutil that returns JSON-serialisable
dicts for each running process.
"""

from __future__ import annotations

import psutil
from typing import List


def collect_processes() -> List[dict]:
    """
    Snapshot every running process and return a list of dicts.
    Fields that are inaccessible (e.g. due to OS permissions) default to None.
    """
    results: List[dict] = []

    for proc in psutil.process_iter(
        attrs=["pid", "name", "username", "status",
               "cpu_percent", "memory_info", "create_time",
               "cmdline", "ppid", "exe"]
    ):
        try:
            info = proc.info  # type: ignore[attr-defined]

            # Memory in MB
            mem_info = info.get("memory_info")
            memory_mb = round(mem_info.rss / (1024 * 1024), 2) if mem_info else 0.0

            # Open TCP connections (best-effort)
            connections = []
            try:
                for c in proc.connections(kind="tcp"):
                    connections.append({
                        "laddr": c.laddr.ip if c.laddr else None,
                        "lport": c.laddr.port if c.laddr else None,
                        "raddr": c.raddr.ip if c.raddr else None,
                        "rport": c.raddr.port if c.raddr else None,
                        "status": c.status,
                    })
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            results.append({
                "pid":          info.get("pid"),
                "name":         info.get("name") or "",
                "username":     info.get("username") or "",
                "status":       info.get("status") or "",
                "cpu_percent":  info.get("cpu_percent") or 0.0,
                "memory_mb":    memory_mb,
                "ppid":         info.get("ppid"),
                "exe":          info.get("exe") or "",
                "cmdline":      " ".join(info.get("cmdline") or []),
                "create_time":  info.get("create_time"),
                "connections":  connections,
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    # Sort by CPU descending so the most active processes appear first
    results.sort(key=lambda p: p["cpu_percent"], reverse=True)
    return results


def get_system_summary() -> dict:
    """Return a lightweight system-level snapshot."""
    vm   = psutil.virtual_memory()
    cpu  = psutil.cpu_percent(interval=0.1)
    disk = psutil.disk_usage("/")

    return {
        "cpu_percent":       cpu,
        "memory_total_mb":   round(vm.total   / (1024 * 1024), 2),
        "memory_used_mb":    round(vm.used    / (1024 * 1024), 2),
        "memory_percent":    vm.percent,
        "disk_total_gb":     round(disk.total  / (1024 ** 3), 2),
        "disk_used_gb":      round(disk.used   / (1024 ** 3), 2),
        "disk_percent":      disk.percent,
        "process_count":     len(psutil.pids()),
    }
