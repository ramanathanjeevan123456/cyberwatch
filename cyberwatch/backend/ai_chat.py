"""
AI chat engine — uses httpx directly to call any OpenAI-compatible API
(OpenAI, Ollama, LM Studio, Together AI, etc.).
Avoids the openai-sdk / httpx version conflict on Python 3.14.
"""

from __future__ import annotations

import json
import os
from typing import List

import httpx

_SYSTEM_PROMPT = """You are CyberWatch AI — an expert cybersecurity analyst and \
research assistant embedded in a real-time process monitoring tool.

Your capabilities:
• Analyse live process/task-manager data and explain suspicious findings
• Help the user research malware families, CVEs, TTPs (MITRE ATT&CK), IOCs, \
  and defensive techniques
• Explain threat-hunting strategies, forensic analysis, and incident response
• Provide remediation advice for flagged processes
• Answer general cybersecurity questions (reverse engineering, pen-testing, \
  blue-team operations, OSINT, etc.)

Guidelines:
• Be precise, technical, and concise
• When live process data is provided in the context, refer to it directly
• If you spot something alarming in the data, proactively call it out
• Never provide instructions that would enable harm to third-party systems
• Format code, commands, and process names in backticks
• Use Markdown for readability (headers, bullets, bold)
"""


class AIChat:
    def __init__(self) -> None:
        self.api_key  = os.getenv("OPENAI_API_KEY", "ollama")
        base_url      = os.getenv("OPENAI_BASE_URL", "http://localhost:11434/v1")
        self.model    = os.getenv("OPENAI_MODEL", "llama3")
        # Normalise base URL — strip trailing slash
        self.base_url = base_url.rstrip("/")

    # ── Public interface ──────────────────────────────────────────────────────

    async def chat(
        self,
        history: List[dict],
        user_message: str,
        process_context: dict | None = None,
    ) -> str:
        """
        Send a conversation turn to the LLM.
        history       — previous [{"role": ..., "content": ...}] messages
        user_message  — the new user turn
        process_context — optional dict injected as a system note
        """
        messages: List[dict] = [{"role": "system", "content": _SYSTEM_PROMPT}]

        if process_context:
            ctx_text = self._format_context(process_context)
            messages.append({
                "role": "system",
                "content": f"=== LIVE SYSTEM SNAPSHOT ===\n{ctx_text}",
            })

        # Cap history at last 40 messages to control token usage
        messages.extend(history[-40:])
        messages.append({"role": "user", "content": user_message})

        payload = {
            "model":       self.model,
            "messages":    messages,
            "temperature": 0.4,
            "max_tokens":  1024,
        }

        headers = {
            "Content-Type":  "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }

        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                headers=headers,
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()

        return data["choices"][0]["message"]["content"] or ""

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _format_context(ctx: dict) -> str:
        lines: List[str] = []

        summary = ctx.get("summary", {})
        if summary:
            lines.append(
                f"System: CPU {summary.get('cpu_percent', '?')}% | "
                f"RAM {summary.get('memory_used_mb', '?')} / "
                f"{summary.get('memory_total_mb', '?')} MB "
                f"({summary.get('memory_percent', '?')}%) | "
                f"Processes: {summary.get('process_count', '?')}"
            )

        alerts = ctx.get("alerts", [])
        if alerts:
            lines.append(f"\n ACTIVE ALERTS ({len(alerts)}):")
            for a in alerts[:20]:
                lines.append(
                    f"  [{a['severity']}] PID {a['pid']} {a['name']} — {a['reason']}"
                )

        procs = ctx.get("processes", [])
        if procs:
            lines.append("\nTop processes (by CPU):")
            for p in procs[:15]:
                lines.append(
                    f"  PID {p['pid']:>6} | {p['name']:<30} | "
                    f"CPU {p['cpu_percent']:>5.1f}% | "
                    f"MEM {p['memory_mb']:>7.1f} MB | "
                    f"User: {p.get('username', '')}"
                )

        return "\n".join(lines)
