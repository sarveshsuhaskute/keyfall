"""The dashboard's API. It listens on this computer only."""

from __future__ import annotations

import threading
import traceback
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import fixes, runner, view
from .engine import DISASTERS, analyze, time_after_step
from .paths import run_dir
from .pcap import to_pcap
from .proof import prove
from .report import build_report

HOST, PORT = "127.0.0.1", 8765
DIST = Path(__file__).resolve().parent.parent / "dashboard" / "dist"


class Question(BaseModel):
    run_id: str
    disaster: str
    device: str | None = None
    step: int = Field(ge=0)
    active: bool = False  # the attacker also sends messages (prediction only)


class NewRun(BaseModel):
    app: str
    scenario: str
    fixes: list[str] = []


class ReportRequest(Question):
    fix_job: str | None = None


app = FastAPI(title="KeyFall", docs_url=None, redoc_url=None, openapi_url=None)
# Refuse other host names, so a web page elsewhere cannot reach this API through DNS tricks.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

_jobs: dict[str, dict] = {}


@app.middleware("http")
async def guard(request: Request, call_next):
    # Browsers do not let other sites add this header, so other sites cannot start runs here.
    if request.method == "POST" and request.headers.get("x-keyfall") != "1":
        return JSONResponse({"detail": "missing X-KeyFall header"}, 403)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api") else "no-cache"
    return response


@app.exception_handler(FileNotFoundError)
async def not_found(_: Request, err: FileNotFoundError):
    return JSONResponse({"detail": str(err)}, 404)


@app.exception_handler(ValueError)
async def bad_value(_: Request, err: ValueError):
    return JSONResponse({"detail": str(err)}, 400)


def start_job(work) -> dict:
    """Run slow work in the background. The page asks for its progress."""
    job_id = uuid.uuid4().hex[:12]
    job = _jobs[job_id] = {"id": job_id, "state": "running", "done": 0, "total": 0, "label": "Starting", "result": None}
    while len(_jobs) > 50:
        _jobs.pop(next(iter(_jobs)))

    def progress(done: int, total: int, label: str) -> None:
        job.update(done=done, total=total, label=label)

    def body() -> None:
        try:
            job["result"] = work(progress)
            job["state"] = "done"
        except Exception as err:
            traceback.print_exc()
            job.update(state="failed", error=str(err))

    threading.Thread(target=body, daemon=True).start()
    return job


@app.get("/api/apps")
def get_apps():
    keep = ("id", "name", "about", "weaknesses", "fixes", "network_fixes", "scenarios")
    return {"apps": [{k: a.get(k, []) for k in keep} for a in runner.apps().values()],
            "disasters": [{"id": k, "name": v} for k, v in DISASTERS.items()]}


@app.get("/api/runs")
def get_runs():
    return {"runs": [r for r in runner.list_runs() if not r.get("trial")]}


@app.post("/api/runs")
def post_run(body: NewRun):
    return start_job(lambda progress: {"run_id": runner.run_scenario(body.app, body.scenario, body.fixes)})


@app.get("/api/runs/{run_id}")
def get_run(run_id: str):
    return view.run_view(run_id)


@app.get("/api/runs/{run_id}/graph")
def get_graph(run_id: str):
    return view.graph_view(run_id)


@app.get("/api/runs/{run_id}/riskmap")
def get_risk(run_id: str, disaster: str = "stolen_device", active: bool = False):
    return view.risk_view(run_id, disaster, active)


@app.get("/api/runs/{run_id}/network")
def get_network(run_id: str):
    return view.network_view(run_id)


@app.get("/api/runs/{run_id}/pcap")
def get_pcap(run_id: str):
    runner.load(run_id)  # a clear error for a run that does not exist
    return Response(to_pcap(run_dir(run_id) / "wire.jsonl"), media_type="application/vnd.tcpdump.pcap",
                    headers={"Content-Disposition": f'attachment; filename="keyfall-{run_id}.pcap"'})


@app.post("/api/runs/{run_id}/padded")
def post_padded(run_id: str):
    return start_job(lambda progress: view.network_view(runner.with_padding(run_id)))


@app.post("/api/analyze")
def post_analyze(q: Question):
    return view.analysis_view(q.run_id, q.disaster, q.device, q.step, q.active)


@app.post("/api/prove")
def post_prove(q: Question):
    _, g = runner.load(q.run_id)
    return prove(g, analyze(g, q.disaster, q.device, time_after_step(g, q.step), active=q.active), q.run_id)


@app.post("/api/fix")
def post_fix(q: Question):
    if q.active:
        raise HTTPException(400, fixes.ACTIVE_ADVICE)
    return start_job(lambda progress: fixes.find_smallest_fix(q.run_id, q.disaster, q.device, q.step, progress))


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    if job_id not in _jobs:
        raise HTTPException(404, "that job is gone")
    return _jobs[job_id]


@app.post("/api/report")
def post_report(q: ReportRequest):
    job = _jobs.get(q.fix_job or "")
    html = build_report(q.run_id, q.disaster, q.device, q.step, job["result"] if job else None, q.active)
    return HTMLResponse(html, headers={"Content-Disposition": f'attachment; filename="keyfall-{q.run_id}.html"'})


@app.get("/api/{rest:path}")
def no_api(rest: str):
    raise HTTPException(404, "no such API call")


if DIST.exists():
    app.mount("/", StaticFiles(directory=DIST, html=True), name="dashboard")
else:

    @app.get("/")
    def missing_dashboard():
        return HTMLResponse("<p>The dashboard is not built yet. Run <code>make setup</code> first.</p>", 503)


def serve(port: int = PORT) -> None:
    import uvicorn

    uvicorn.run(app, host=HOST, port=port, log_level="warning")


__all__ = ["app", "serve"]
