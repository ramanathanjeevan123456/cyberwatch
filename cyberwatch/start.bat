@echo off
echo ============================================================
echo  CyberWatch AI — Backend Startup
echo ============================================================

cd /d "%~dp0backend"

if not exist ".env" (
    echo [WARN] .env not found — copying .env.example
    copy .env.example .env
    echo [INFO] Edit .env to set your OPENAI_API_KEY or Ollama URL
)

echo [INFO] Installing Python dependencies...
pip install -r requirements.txt

echo.
echo [INFO] Starting server on http://localhost:8000
echo [INFO] Open your browser at http://localhost:8000
echo.
python main.py
