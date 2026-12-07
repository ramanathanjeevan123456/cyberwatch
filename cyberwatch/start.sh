#!/usr/bin/env bash
set -e

cd "$(dirname "$0")/backend"

if [ ! -f ".env" ]; then
  echo "[WARN] .env not found — copying .env.example"
  cp .env.example .env
  echo "[INFO] Edit .env to set OPENAI_API_KEY or Ollama URL"
fi

echo "[INFO] Installing Python dependencies…"
pip install -r requirements.txt

echo ""
echo "[INFO] Starting CyberWatch AI on http://localhost:8000"
echo "[INFO] Open your browser at http://localhost:8000"
echo ""
python main.py
