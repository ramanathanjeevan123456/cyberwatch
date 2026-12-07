"""
CyberWatch AI — FastAPI backend
  • GET  /api/processes        → current process snapshot + threat alerts
  • GET  /api/summary          → system-level metrics
  • POST /api/chat             → AI chat turn
  • WS   /ws/processes         → real-time process stream (5-second interval)
"""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ai_chat import AIChat
from process_collector import collect_processes, get_system_summary
from threat_engine import analyze_processes

load_dotenv()

# ── Shared state ──────────────────────────────────────────────────────────────

_ai = AIChat()

# In-memory chat history per session (keyed by session_id)
_sessions: dict[str, list[dict]] = {}


# ── FastAPI app ───────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    yield  # nothing to set up / tear down for now


app = FastAPI(title="CyberWatch AI", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── REST endpoints ────────────────────────────────────────────────────────────

@app.get("/api/processes")
async def get_processes() -> dict[str, Any]:
    processes = collect_processes()
    alerts    = analyze_processes(processes)
    summary   = get_system_summary()
    return {
        "summary":   summary,
        "processes": processes,
        "alerts":    [a.to_dict() for a in alerts],
    }


@app.get("/api/summary")
async def get_summary() -> dict[str, Any]:
    return get_system_summary()


class ChatRequest(BaseModel):
    session_id: str = "default"
    message: str
    include_context: bool = True


@app.post("/api/chat")
async def chat(req: ChatRequest) -> dict[str, str]:
    history = _sessions.setdefault(req.session_id, [])

    context = None
    if req.include_context:
        processes = collect_processes()
        alerts    = analyze_processes(processes)
        summary   = get_system_summary()
        context   = {
            "summary":   summary,
            "processes": processes,
            "alerts":    [a.to_dict() for a in alerts],
        }

    reply = await _ai.chat(
        history=history,
        user_message=req.message,
        process_context=context,
    )

    # Persist conversation
    history.append({"role": "user",      "content": req.message})
    history.append({"role": "assistant", "content": reply})

    return {"reply": reply}


@app.delete("/api/chat/{session_id}")
async def clear_chat(session_id: str) -> dict[str, str]:
    _sessions.pop(session_id, None)
    return {"status": "cleared"}


# ── WebSocket — real-time process feed ───────────────────────────────────────

@app.websocket("/ws/processes")
async def ws_processes(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            processes = collect_processes()
            alerts    = analyze_processes(processes)
            summary   = get_system_summary()

            payload = {
                "summary":   summary,
                "processes": processes[:100],   # cap at 100 rows for UI
                "alerts":    [a.to_dict() for a in alerts],
            }
            await websocket.send_text(json.dumps(payload))
            await asyncio.sleep(5)

    except WebSocketDisconnect:
        pass
    except Exception:
        await websocket.close()


# ── Static frontend ───────────────────────────────────────────────────────────

_FRONTEND = os.path.join(os.path.dirname(__file__), "..", "frontend")

if os.path.isdir(_FRONTEND):
    app.mount("/static", StaticFiles(directory=_FRONTEND), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_index():
        return FileResponse(os.path.join(_FRONTEND, "index.html"))


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8000")),
        reload=True,
    )
