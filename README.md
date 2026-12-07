# 🛡️ CyberWatch — AI-Powered Process Monitoring

CyberWatch is an AI-powered security monitoring tool that passively monitors running system processes through Task Manager data, assigns a risk score to each Process ID (PID), and flags potentially suspicious activity.

Users can interact with the integrated AI to understand why a process received a high risk score and request further analysis.

## ✨ Key Features

- **Passive Monitoring:** Continuously monitors running processes without requiring manual scans.
- **PID-Based Risk Scoring:** Assigns a risk score to each process based on observed behaviour and relevant indicators.
- **Threat Detection:** Flags processes with unusually high risk scores.
- **Real-Time Alerts:** Notifies users when suspicious processes are detected.
- **AI Analysis:** Allows users to ask questions about flagged processes.
- **Risk Explanations:** Explains why a particular PID received a high score.
- **Interactive Investigation:** Helps users understand suspicious process activity through AI-assisted analysis.

## ⚙️ How It Works

1. CyberWatch collects information about active system processes.
2. Each process is evaluated using defined security indicators.
3. A risk score is assigned to every monitored PID.
4. Processes exceeding the configured risk threshold are flagged.
5. Users receive alerts about potentially suspicious processes.
6. Users can ask the AI to investigate and explain the risk indicators.

## 🧠 AI Integration

The AI component helps users interpret monitoring results by:

- Explaining why a process has a high risk score.
- Analysing available process information.
- Identifying potentially suspicious indicators.
- Providing understandable security insights.

**Note:** AI analysis supports investigation and does not independently confirm that a process is malicious.

## 🛠️ Tech Stack

*To be updated based on the implementation.*

- Python
- Process Monitoring
- Risk Scoring Engine
- AI / LLM Integration

## 🚀 Project Status

<badge>Under Development</badge>

CyberWatch is currently under development. Features and detection capabilities may evolve as the project progresses.

## 🎯 Vision

To make system-level security monitoring more accessible by combining passive process monitoring, risk-based detection, and AI-assisted investigation into a single tool.

## ▶️ How to Run

1. Download or clone the CyberWatch repository.
2. Navigate to the project folder.
3. Locate `cyberwatch.bat`.
4. **Double-click `cyberwatch.bat`** to launch CyberWatch.
5. Wait for the application to initialize.

CyberWatch will start its process monitoring functionality automatically after launch.

> **Note:** Run `cyberwatch.bat` from the project directory. Make sure the required dependencies are installed before launching.
---

**CyberWatch — Monitor. Detect. Understand.**
