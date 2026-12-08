from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import os
import requests
import base64
import time
import threading
from datetime import datetime, timezone

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

VT_API_KEY = os.getenv("VT_API_KEY")

# ---------------------------------------------------------------------------
# Service state (in memory, so it resets whenever Render restarts or sleeps)
# ---------------------------------------------------------------------------
STARTED_AT = time.time()
APP_VERSION = os.getenv("RENDER_GIT_COMMIT", "dev")[:7]  # Render sets this env var

_lock = threading.Lock()  # requests run in a thread pool, so guard shared counters
_stats = {
    "checks_total": 0,
    "results": {"safe": 0, "suspicious": 0, "malicious": 0, "unknown": 0, "error": 0},
    "virustotal": {
        "last_http_status": None,
        "last_success_at": None,
        "last_failure_at": None,
    },
}


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def record_check(result, vt_http_status=None):
    """Remember the outcome of one /check-url call.
    result: safe | suspicious | malicious | unknown | error
    vt_http_status: the last HTTP code VirusTotal gave us (None if we never reached it)."""
    with _lock:
        _stats["checks_total"] += 1
        _stats["results"][result] += 1
        if vt_http_status is not None:
            vt = _stats["virustotal"]
            vt["last_http_status"] = vt_http_status
            if vt_http_status == 200:
                vt["last_success_at"] = now_iso()
            else:
                vt["last_failure_at"] = now_iso()


class URLRequest(BaseModel):
    url: str

@app.api_route("/", methods=["GET", "HEAD"])
def root():
    return {"status": "backend running"}


# ---------------------------------------------------------------------------
# 1) /health  -> LIVENESS: is the server process responding?
#    Does no work and checks nothing, so it only fails if the process is dead.
#    Use this one for UptimeRobot (keep-alive) and Render's Health Check Path.
# ---------------------------------------------------------------------------
@app.api_route("/health", methods=["GET", "HEAD"], include_in_schema=False)
def health():
    return {"success": True, "status": "ok", "timestamp": now_iso()}


# ---------------------------------------------------------------------------
# 2) /ready  -> READINESS: are the essential dependencies ready?
#    Returns 200 when ready and 503 when not, so monitors can tell the difference.
#    Only checks configuration, so it never spends VirusTotal quota.
# ---------------------------------------------------------------------------
@app.api_route("/ready", methods=["GET", "HEAD"], include_in_schema=False)
def ready():
    checks = {"virustotal_api_key": "ok" if VT_API_KEY else "missing"}
    is_ready = all(v == "ok" for v in checks.values())
    return JSONResponse(
        status_code=200 if is_ready else 503,
        content={
            "success": is_ready,
            "status": "ready" if is_ready else "not_ready",
            "checks": checks,
            "timestamp": now_iso(),
        },
    )


# ---------------------------------------------------------------------------
# 3) /api/status  -> APPLICATION STATUS: how is the link checker doing?
#    Always answers 200 (it is information, not a probe). Read "status" in the body:
#    operational | degraded | down
#    Built from the results of real /check-url calls, so it costs no extra VT requests.
# ---------------------------------------------------------------------------
@app.api_route("/api/status", methods=["GET", "HEAD"])
def api_status():
    with _lock:
        total = _stats["checks_total"]
        results = dict(_stats["results"])
        vt = dict(_stats["virustotal"])

    configured = bool(VT_API_KEY)
    failed_last = bool(vt["last_failure_at"]) and (
        vt["last_success_at"] is None or vt["last_failure_at"] > vt["last_success_at"]
    )

    if not configured:
        overall = "down"        # can't check links at all
    elif failed_last:
        overall = "degraded"    # VirusTotal's most recent answer was a failure
    else:
        overall = "operational"

    return {
        "service": "aadameet-link-checker",
        "version": APP_VERSION,
        "status": overall,
        "started_at": datetime.fromtimestamp(STARTED_AT, timezone.utc).isoformat(),
        "uptime_seconds": int(time.time() - STARTED_AT),
        "dependencies": {
            "virustotal": {
                "configured": configured,
                "last_http_status": vt["last_http_status"],
                "last_success_at": vt["last_success_at"],
                "last_failure_at": vt["last_failure_at"],
            }
        },
        "link_checks": {"total": total, "results": results},
        "timestamp": now_iso(),
    }


@app.post("/check-url")
def check_url(data: URLRequest):
    if not VT_API_KEY:
        record_check("error")
        return {"status": "error", "reason": "VT_API_KEY missing"}

    headers = {
        "x-apikey": VT_API_KEY
    }

    # Step 1: submit URL
    submit = requests.post(
        "https://www.virustotal.com/api/v3/urls",
        headers=headers,
        data={"url": data.url}
    )

    if submit.status_code != 200:
        record_check("unknown", submit.status_code)
        return {"status": "unknown"}

    analysis_id = submit.json()["data"]["id"]

    # Step 2: wait briefly (VT needs time)
    time.sleep(1.5)

    # Step 3: get analysis result
    result = requests.get(
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
        headers=headers
    )

    if result.status_code != 200:
        record_check("unknown", result.status_code)
        return {"status": "unknown"}

    stats = result.json()["data"]["attributes"]["stats"]

    if stats["malicious"] > 0:
        outcome = "malicious"
    elif stats["suspicious"] > 0:
        outcome = "suspicious"
    else:
        outcome = "safe"

    record_check(outcome, 200)
    return {"status": outcome}
