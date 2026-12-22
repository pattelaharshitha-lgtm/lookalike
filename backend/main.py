import io, logging, os, zipfile
from pathlib import Path
import pymysql
from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.staticfiles import StaticFiles
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from analysis import analyze_url, normalize_url, redact
from db import query
import intel
import auth

log = logging.getLogger("lookalike")
app = FastAPI(title="LOOKALIKE API", description="Smart Domain and URL Threat Detection Platform", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500"
    ],
    allow_origin_regex=r"chrome-extension://.*",
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"]
)


# Blocks DNS-rebinding: a web page cannot reach this local API under its own host name
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"]
                   + [h.strip() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()])
app.include_router(auth.router)


class URLScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    source: str = Field("web", pattern="^(web|extension)$")


class DomainSearchRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    organization_name: str | None = Field(None, max_length=100)


class ReportRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    impersonated_domain: str = Field(min_length=1, max_length=253)
    reason: str = Field(min_length=5, max_length=2000)


def fail(status, message):
    return JSONResponse({"detail": message}, status_code=status)


@app.exception_handler(RequestValidationError)
def invalid(request, exc):
    e = exc.errors()[0]
    return fail(422, f"{e['loc'][-1]}: {e['msg']}")


@app.exception_handler(pymysql.MySQLError)
def database_down(request, exc):
    log.error("Database error: %s", exc)
    return fail(503, "Database is unavailable.")


def clean_domain(value):
    domain = value.strip().lower().removeprefix("www.")
    if not intel.is_valid_domain(domain):
        raise HTTPException(400, "Please enter a valid domain name.")
    return domain


def clean_url(value):
    try:
        return normalize_url(value)
    except ValueError:
        raise HTTPException(400, "Please enter a valid http or https URL.")


def record_scan(url, a, source, uid):
    safe = redact(url)
    recent = query("SELECT scan_id FROM url_scans WHERE url=%s AND source=%s "
                   "AND user_id=%s AND scanned_at > NOW() - INTERVAL 60 SECOND", (safe, source, uid))
    if not recent:
        query("INSERT INTO url_scans (url, hostname, risk_score, risk_level, indicators, source, user_id) "
              "VALUES (%s,%s,%s,%s,%s,%s,%s)",
              (safe, a["hostname"], a["risk_score"], a["risk_level"], ", ".join(a["indicators"]), source, uid))
    if a["risk_level"] != "Low" and not query("SELECT alert_id FROM alerts WHERE url=%s AND user_id=%s AND is_read=FALSE", (safe, uid)):
        query("INSERT INTO alerts (alert_type, message, severity, url, user_id) VALUES ('url_scan',%s,%s,%s,%s)",
              (" ".join(a["reasons"]), a["risk_level"], safe, uid))


@app.post("/scan-url")
def scan_url(request: URLScanRequest, user=Depends(auth.current_user)):
    url = clean_url(request.url)
    saved = True
    try:
        targets = [r["domain_name"] for r in query(
            "SELECT domain_name FROM target_domains WHERE is_active AND user_id=%s", (user["user_id"],))]
    except pymysql.MySQLError:
        targets, saved = [], False
    analysis = analyze_url(url, targets)
    if saved:
        try:
            record_scan(url, analysis, request.source, user["user_id"])
        except pymysql.MySQLError as e:
            log.error("Scan not saved: %s", e)
            saved = False
    return {"project": "LOOKALIKE", "submitted_url": url, "scan_status": "Completed",
            "saved": saved, "analysis": analysis,
            "disclaimer": "This result is based on basic URL indicators. "
                          "It does not prove whether a website is malicious or safe."}


@app.post("/search-domain")
def search_domain(request: DomainSearchRequest, user=Depends(auth.current_user)):
    domain = clean_domain(request.domain)
    variations = intel.generate_domain_variations(domain)
    scores = {v: intel.similarity(domain, v) for v in variations}
    variations.sort(key=lambda v: (intel.skeleton(v) != intel.skeleton(domain), -scores[v], v))
    saved = True
    try:
        query("INSERT INTO target_domains (domain_name, organization_name, user_id) VALUES (%s,%s,%s) "
              "ON DUPLICATE KEY UPDATE is_active=TRUE", (domain, request.organization_name, user["user_id"]))
        target = query("SELECT target_id FROM target_domains WHERE domain_name=%s AND user_id=%s",
                       (domain, user["user_id"]))[0]["target_id"]
        query("INSERT IGNORE INTO candidate_domains (target_id, candidate_domain, detection_method) "
              "VALUES (%s,%s,%s)", [(target, v, "variation") for v in variations], many=True)
    except pymysql.MySQLError as e:
        log.error("Domains not saved: %s", e)
        saved = False
    return {"official_domain": domain, "total_variations": len(variations), "variations": variations,
            "similarity": scores, "saved": saved}


@app.get("/dns/{domain}")
def dns_records(domain: str, user=Depends(auth.current_user)):
    result = intel.dns_lookup(clean_domain(domain))
    result["saved"] = False
    try:
        row = query("SELECT c.candidate_id FROM candidate_domains c JOIN target_domains t ON t.target_id=c.target_id "
                    "WHERE c.candidate_domain=%s AND t.user_id=%s", (result["domain"], user["user_id"]))
        if row and result["status"] != "lookup_failed" and not result["errors"]:
            cid = row[0]["candidate_id"]
            query("DELETE FROM dns WHERE candidate_id=%s", (cid,))
            if result["records"]:
                query("INSERT INTO dns (candidate_id, record_type, record_value, ttl) VALUES (%s,%s,%s,%s)",
                      [(cid, r["type"], r["value"], r["ttl"]) for r in result["records"]], many=True)
            result["saved"] = True
    except pymysql.MySQLError as e:
        log.error("DNS not saved: %s", e)
    return result


@app.get("/certificates/{domain}")
def certificate_records(domain: str, user=Depends(auth.current_user)):
    domain = clean_domain(domain)
    try:
        records = intel.certificates(domain)
    except (OSError, ValueError):
        raise HTTPException(502, "crt.sh is unavailable. Try again later.")
    return {"domain": domain, "records": records,
            "note": "Certificate records show issuance only. They are not evidence of malicious activity."}


@app.post("/reports", status_code=201)
def create_report(report: ReportRequest, user=Depends(auth.current_user)):
    url = redact(clean_url(report.url))
    domain = clean_domain(report.impersonated_domain)
    reason = report.reason.strip()
    if len(reason) < 5:
        raise HTTPException(400, "Please describe why the link is suspicious.")
    old = query("SELECT report_id FROM reports WHERE url=%s AND impersonated_domain=%s AND user_id=%s",
                (url, domain, user["user_id"]))
    rid = old[0]["report_id"] if old else query(
        "INSERT INTO reports (url, impersonated_domain, reason, user_id) VALUES (%s,%s,%s,%s)",
        (url, domain, reason, user["user_id"]))
    return {"report_id": rid, "message": "This URL was already reported." if old else "Report saved. Thank you."}


@app.get("/scans")
def scans(limit: int = 100, user=Depends(auth.current_user)):
    return {"scans": query("SELECT * FROM url_scans WHERE user_id=%s ORDER BY scan_id DESC LIMIT %s",
                           (user["user_id"], max(1, min(limit, 500))))}


@app.delete("/scans")
def clear_scans(source: str | None = None, user=Depends(auth.current_user)):
    if source:
        query("DELETE FROM url_scans WHERE user_id=%s AND source=%s", (user["user_id"], source))
    else:
        query("DELETE FROM url_scans WHERE user_id=%s", (user["user_id"],))
    return {"message": "History cleared."}


@app.get("/alerts")
def alerts(unread: bool = False, user=Depends(auth.current_user)):
    where = "AND is_read=FALSE " if unread else ""
    return {"alerts": query(f"SELECT * FROM alerts WHERE user_id=%s {where}ORDER BY alert_id DESC LIMIT 200",
                            (user["user_id"],))}


@app.patch("/alerts/{alert_id}/read")
def mark_read(alert_id: int, user=Depends(auth.current_user)):
    if not query("SELECT alert_id FROM alerts WHERE alert_id=%s AND user_id=%s", (alert_id, user["user_id"])):
        raise HTTPException(404, "Alert not found.")
    query("UPDATE alerts SET is_read=TRUE WHERE alert_id=%s", (alert_id,))
    return {"alert_id": alert_id, "is_read": True}


@app.get("/health")
def health():
    try:
        query("SELECT 1 FROM url_scans LIMIT 1")
        return {"status": "ok", "database": "connected"}
    except pymysql.MySQLError:
        return {"status": "degraded", "database": "unavailable"}


@app.get("/")
def home():
    return {
        "message": "Welcome to LOOKALIKE!",
        "status": "Backend is running successfully"
    }


@app.get("/about")
def about():
    return {
        "project": "LOOKALIKE",
        "purpose": "Detect suspicious URLs and lookalike domains",
        "version": app.version
    }


ROOT = Path(__file__).resolve().parent.parent


@app.get("/extension.zip")
def extension_zip():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted((ROOT / "extension").iterdir()):
            if f.is_file():
                z.write(f, "lookalike-extension/" + f.name)
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": "attachment; filename=lookalike-extension.zip"})


app.mount("/app", StaticFiles(directory=ROOT / "frontend", html=True), name="website")
