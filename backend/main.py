"""FastAPI entry point — serves API + static frontend."""

from __future__ import annotations
import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from backend.mock_alerts import ALERTS, SCENARIOS
from backend.pipeline import run_pipeline
from backend.alert_generator import generate_batch
from backend.models import CrowdStrikeAlert
from backend import saviynt_client

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

app = FastAPI(title="CrowdStrike + Saviynt Integration", version="1.0.0")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


# ── API Routes ───────────────────────────────────────────────────────────────

@app.get("/api/scenarios")
async def list_scenarios():
    """Return all 8 demo scenarios grouped by use case."""
    grouped: dict[str, list] = {}
    for s in SCENARIOS:
        grouped.setdefault(s.use_case, []).append(s.model_dump())
    return {"scenarios": grouped}


@app.get("/api/alerts/generate")
async def generate_alerts(count: int = 5):
    """Generate random CrowdStrike alerts from data pools."""
    count = max(1, min(count, 20))  # clamp 1-20
    alerts = generate_batch(count)
    return {"alerts": [a.model_dump() for a in alerts]}


@app.post("/api/run/custom")
async def run_custom_alert(alert: CrowdStrikeAlert):
    """Run the full 6-step pipeline for an arbitrary alert."""
    try:
        result = await run_pipeline(alert.alert_id, alert)
        return result.model_dump()
    except Exception as e:
        logging.exception("Pipeline error (custom alert)")
        raise HTTPException(500, str(e))


@app.post("/api/run/{scenario_id}")
async def run_scenario(scenario_id: str):
    """Run the full 6-step pipeline for a given scenario."""
    alert = ALERTS.get(scenario_id)
    if not alert:
        raise HTTPException(404, f"Unknown scenario: {scenario_id}")

    try:
        result = await run_pipeline(scenario_id, alert)
        return result.model_dump()
    except Exception as e:
        logging.exception("Pipeline error")
        raise HTTPException(500, str(e))


@app.get("/api/saviynt/test")
async def test_saviynt():
    """Test Saviynt API connectivity."""
    return await saviynt_client.test_connection()


# ── Frontend Serving ─────────────────────────────────────────────────────────

@app.get("/")
async def serve_root():
    return RedirectResponse(url="/soc")


@app.get("/simulation")
async def serve_simulation():
    return FileResponse(FRONTEND_DIR / "simulation.html")


@app.get("/soc")
async def serve_soc():
    return FileResponse(FRONTEND_DIR / "soc.html")


# Mount static files for any future CSS/JS assets
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")
