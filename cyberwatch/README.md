# CyberWatch AI 🛡️

A real-time AI-powered cybersecurity monitor with process/task-manager surveillance, 
threat detection, and an intelligent chat assistant for cybersecurity research.

---

## Features

| Feature | Description |
|---------|-------------|
| **Real-time Process Monitor** | Live WebSocket feed of all running processes (PID, CPU%, RAM, status, user) |
| **AI Threat Detection** | Heuristic engine flags LOLBins, known malware names, crypto-miners, suspicious ports, memory/CPU abuse |
| **Alert Severity** | Four levels: `CRITICAL` · `HIGH` · `MEDIUM` · `LOW` with per-process detail |
| **AI Chat Assistant** | Cybersecurity-focused AI with live process context — ask about running processes, CVEs, malware, MITRE ATT&CK, incident response |
| **Dark Theme UI** | Three-panel layout: Alert sidebar · Process table · AI chat |
| **Cross-platform** | Works on Windows, macOS, Linux |

---

## Quick Start

### Prerequisites
- Python 3.10+
- An AI provider (pick one):
  - **OpenAI** — API key from https://platform.openai.com
  - **Ollama** (free, local) — install from https://ollama.com, then `ollama pull llama3`

### 1. Configure your AI provider

```bash
cd cyberwatch/backend
cp .env.example .env
```

Edit `.env`:

```env
# OpenAI
OPENAI_API_KEY=sk-...
OPENAI_MODEL=gpt-4o-mini

# --- OR Ollama (local) ---
# OPENAI_BASE_URL=http://localhost:11434/v1
# OPENAI_API_KEY=ollama
# OPENAI_MODEL=llama3
```

### 2. Start the server

**Windows:**
```bat
cyberwatch\start.bat
```

**macOS / Linux:**
```bash
chmod +x cyberwatch/start.sh
cyberwatch/start.sh
```

**Manual:**
```bash
cd cyberwatch/backend
pip install -r requirements.txt
python main.py
```

### 3. Open the app

Visit **http://localhost:8000** in your browser.

---

## Architecture

```
cyberwatch/
├── backend/
│   ├── main.py              ← FastAPI app + REST API + WebSocket
│   ├── process_collector.py ← psutil wrapper, process snapshots
│   ├── threat_engine.py     ← Heuristic threat detection rules
│   ├── ai_chat.py           ← OpenAI/Ollama chat with system prompt
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   └── index.html           ← Single-file dark-theme UI
├── start.bat                ← Windows launcher
└── start.sh                 ← Unix launcher
```

### API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/processes` | Full process snapshot + threat alerts |
| `GET` | `/api/summary` | System CPU/RAM/disk metrics |
| `POST` | `/api/chat` | AI chat turn |
| `DELETE` | `/api/chat/{session_id}` | Clear conversation history |
| `WS` | `/ws/processes` | Real-time process stream (5s interval) |

---

## Threat Detection Rules

The heuristic engine checks every process against:

- **Known malware names** — mimikatz, meterpreter, xmrig, njrat, etc.
- **LOLBin patterns** — mshta, rundll32, regsvr32, certutil, bitsadmin, wscript
- **Network tools** — nmap, wireshark, tcpdump
- **Attacker ports** — 4444, 1337, 31337, and other well-known C2 ports
- **Resource abuse** — CPU > 85% or RAM > 1500 MB
- **Excessive connections** — more than 50 open TCP connections
- **Missing username** — may indicate privilege escalation

---

## Cybersecurity Research Queries (example prompts)

- *"What suspicious processes are running right now?"*
- *"Explain the current CRITICAL alert for PID 1234"*
- *"What MITRE ATT&CK techniques match what I'm seeing?"*
- *"How do I investigate a process that's listening on port 4444?"*
- *"What is a living-off-the-land attack?"*
- *"How does ransomware typically behave at the process level?"*
