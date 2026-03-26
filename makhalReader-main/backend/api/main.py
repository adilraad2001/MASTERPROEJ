import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from typing import AsyncGenerator, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from auth import (
    COOKIE_NAME,
    _check_rate_limit,
    _clear_failure,
    _client_ip,
    _record_failure,
    clear_session_cookie,
    create_session,
    delete_session,
    purge_expired_sessions,
    require_session,
    set_session_cookie,
    verify_password,
)
from database import Vulnerability, VulnSource, SessionLocal, get_db, init_db
from models import (
    DashboardStats,
    InternalRiskUpdate,
    InternalVulnCreate,
    SeverityCount,
    VulnerabilityListItem,
    VulnerabilityOut,
    VulnSourceCreate,
    VulnSourceOut,
    VulnSourceWithCount,
)

API_SECRET = os.getenv("API_SECRET", "changeme")

_cors_origin = os.getenv("CORS_ORIGIN", "")
_cors_origins = [_cors_origin] if _cors_origin else []

app = FastAPI(title="VulnTracker API", docs_url=None, redoc_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "X-Internal-Secret"],
)

# SSE queue registry
_sse_queues: Dict[str, asyncio.Queue] = {}

# ---------------------------------------------------------------------------
# Default vulnerability sources
# ---------------------------------------------------------------------------

DEFAULT_SOURCES = [
    # ── Official CVE databases ──
    {"url": "https://services.nvd.nist.gov/rest/json/cves/2.0", "name": "NVD (NIST)", "source_type": "nist", "category": "CVE Database"},
    {"url": "https://cve.circl.lu/api/last", "name": "CIRCL CVE", "source_type": "circl", "category": "CVE Database"},
    # ── National CERTs ──
    {"url": "https://www.dgssi.gov.ma/fr/bulletins.html", "name": "DGSSI Morocco", "source_type": "dgssi", "category": "CERT"},
    # ── Vendor Security Advisories (RSS) ──
    {"url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "name": "CISA Advisories", "source_type": "rss", "category": "Advisory"},
    {"url": "https://github.com/advisories?query=type%3Areviewed&type=reviewed.atom", "name": "GitHub Advisories", "source_type": "rss", "category": "Advisory"},
    {"url": "https://www.debian.org/security/dsa-long.en.rdf", "name": "Debian Security", "source_type": "rss", "category": "OS"},
    {"url": "https://ubuntu.com/security/notices/rss.xml", "name": "Ubuntu Security", "source_type": "rss", "category": "OS"},
    {"url": "https://access.redhat.com/hydra/rest/securitydata/cve.json", "name": "Red Hat CVE", "source_type": "rss", "category": "OS"},
    # ── Security research / news ──
    {"url": "https://portswigger.net/research/rss", "name": "PortSwigger Research", "source_type": "rss", "category": "Research"},
    {"url": "https://googleprojectzero.blogspot.com/feeds/posts/default", "name": "Google Project Zero", "source_type": "rss", "category": "Research"},
    {"url": "https://blog.trailofbits.com/feed/", "name": "Trail of Bits", "source_type": "rss", "category": "Research"},
    {"url": "https://krebsonsecurity.com/feed/", "name": "Krebs on Security", "source_type": "rss", "category": "News"},
    {"url": "https://www.schneier.com/feed/atom/", "name": "Bruce Schneier", "source_type": "rss", "category": "News"},
    {"url": "https://www.bleepingcomputer.com/feed/", "name": "BleepingComputer", "source_type": "rss", "category": "News"},
    {"url": "https://thehackernews.com/feeds/posts/default", "name": "The Hacker News", "source_type": "rss", "category": "News"},
    {"url": "https://feeds.feedburner.com/TheHackersNews", "name": "THN Feed", "source_type": "rss", "category": "News"},
]


@app.on_event("startup")
async def startup():
    init_db()
    purge_expired_sessions()
    db = SessionLocal()
    try:
        existing_urls = {url for (url,) in db.query(VulnSource.url).all()}
        added = 0
        for src in DEFAULT_SOURCES:
            if src["url"] not in existing_urls:
                db.add(VulnSource(**src))
                added += 1
        if added:
            db.commit()
            print(f"[startup] Added {added} default vulnerability source(s)")
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

class LoginRequest(BaseModel):
    password: str
    remember: bool = False


@app.post("/auth/login")
async def login(body: LoginRequest, request: Request, response: Response):
    ip = _client_ip(request)
    _check_rate_limit(ip)
    if not verify_password(body.password):
        _record_failure(ip)
        raise HTTPException(status_code=401, detail="Invalid password")
    _clear_failure(ip)
    token = create_session(remember=body.remember, user_agent=request.headers.get("User-Agent"))
    set_session_cookie(response, token, body.remember)
    return {"ok": True}


@app.post("/auth/logout")
async def logout(request: Request, response: Response):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        delete_session(token)
    clear_session_cookie(response)
    return {"ok": True}


@app.get("/auth/status")
async def auth_status(request: Request):
    from auth import validate_session
    token = request.cookies.get(COOKIE_NAME)
    if not token or not validate_session(token):
        raise HTTPException(status_code=401, detail="Not authenticated")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Public — health check
# ---------------------------------------------------------------------------

@app.get("/api/health")
async def health():
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Protected API routes
# ---------------------------------------------------------------------------

_auth = Depends(require_session)


# ── Dashboard ──

@app.get("/api/dashboard", response_model=DashboardStats)
async def get_dashboard(db: Session = Depends(get_db), _: None = _auth):
    total = db.query(func.count(Vulnerability.id)).scalar() or 0
    critical = db.query(func.count(Vulnerability.id)).filter(Vulnerability.severity == "critical").scalar() or 0
    high = db.query(func.count(Vulnerability.id)).filter(Vulnerability.severity == "high").scalar() or 0
    medium = db.query(func.count(Vulnerability.id)).filter(Vulnerability.severity == "medium").scalar() or 0
    low = db.query(func.count(Vulnerability.id)).filter(Vulnerability.severity == "low").scalar() or 0

    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    new_today = db.query(func.count(Vulnerability.id)).filter(Vulnerability.created_at >= today_start).scalar() or 0
    unreviewed = db.query(func.count(Vulnerability.id)).filter(Vulnerability.status == "new").scalar() or 0

    by_severity = [
        SeverityCount(severity="critical", count=critical),
        SeverityCount(severity="high", count=high),
        SeverityCount(severity="medium", count=medium),
        SeverityCount(severity="low", count=low),
    ]

    return DashboardStats(
        total=total,
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        new_today=new_today,
        unreviewed=unreviewed,
        by_severity=by_severity,
    )


# ── Vulnerabilities CRUD ──

@app.get("/api/vulnerabilities", response_model=List[VulnerabilityListItem])
async def list_vulnerabilities(
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    sort: str = Query("date", enum=["date", "cvss", "risk"]),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    search: Optional[str] = Query(None, max_length=200),
    bookmarked: Optional[bool] = Query(None),
    is_read: Optional[str] = Query(None, enum=["true", "false"]),
    db: Session = Depends(get_db),
    _: None = _auth,
):
    query = db.query(Vulnerability)

    if search:
        like = f"%{search}%"
        query = query.filter(
            or_(
                Vulnerability.cve_id.ilike(like),
                Vulnerability.title.ilike(like),
                Vulnerability.description.ilike(like),
                Vulnerability.risk_tags_json.ilike(like),
            )
        )

    if status:
        query = query.filter(Vulnerability.status == status)

    if severity:
        query = query.filter(Vulnerability.severity == severity)

    if bookmarked is not None:
        query = query.filter(Vulnerability.is_bookmarked == bookmarked)

    if is_read == "true":
        query = query.filter(Vulnerability.is_read == True)
    elif is_read == "false":
        query = query.filter(Vulnerability.is_read == False)

    if sort == "cvss":
        query = query.order_by(Vulnerability.cvss_score.desc().nullslast(), Vulnerability.created_at.desc())
    elif sort == "risk":
        query = query.order_by(Vulnerability.risk_score.desc().nullslast(), Vulnerability.created_at.desc())
    else:
        query = query.order_by(Vulnerability.published_at.desc().nullslast(), Vulnerability.created_at.desc())

    query = query.offset(offset).limit(limit)
    results = query.all()
    return [VulnerabilityListItem.model_validate(v) for v in results]


@app.get("/api/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
async def get_vulnerability(vuln_id: int, db: Session = Depends(get_db), _: None = _auth):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return VulnerabilityOut.model_validate(vuln)


class StatusUpdate(BaseModel):
    status: str  # new, reviewing, mitigated, accepted, false_positive


@app.post("/api/vulnerabilities/{vuln_id}/status")
async def update_status(vuln_id: int, body: StatusUpdate, db: Session = Depends(get_db), _: None = _auth):
    valid = {"new", "reviewing", "mitigated", "accepted", "false_positive"}
    if body.status not in valid:
        raise HTTPException(status_code=422, detail=f"Invalid status. Must be one of: {valid}")
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.status = body.status
    vuln.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": vuln.status}


@app.post("/api/vulnerabilities/{vuln_id}/read")
async def mark_read(vuln_id: int, db: Session = Depends(get_db), _: None = _auth):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.is_read = True
    db.commit()
    return {"status": "ok"}


@app.post("/api/vulnerabilities/{vuln_id}/unread")
async def mark_unread(vuln_id: int, db: Session = Depends(get_db), _: None = _auth):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.is_read = False
    db.commit()
    return {"status": "ok"}


@app.post("/api/vulnerabilities/{vuln_id}/bookmark")
async def toggle_bookmark(vuln_id: int, db: Session = Depends(get_db), _: None = _auth):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.is_bookmarked = not vuln.is_bookmarked
    db.commit()
    return {"bookmarked": vuln.is_bookmarked}


# ── Digest ──

@app.get("/api/digest", response_model=List[VulnerabilityListItem])
async def get_digest(
    hours: int = Query(48, ge=1, le=168),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    _: None = _auth,
):
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    results = (
        db.query(Vulnerability)
        .filter(Vulnerability.created_at >= cutoff, Vulnerability.severity.in_(["critical", "high"]))
        .order_by(Vulnerability.cvss_score.desc().nullslast(), Vulnerability.created_at.desc())
        .limit(limit)
        .all()
    )
    return [VulnerabilityListItem.model_validate(v) for v in results]


# ── Sources ──

@app.get("/api/sources", response_model=List[VulnSourceWithCount])
async def list_sources(db: Session = Depends(get_db), _: None = _auth):
    results = (
        db.query(VulnSource, func.count(Vulnerability.id).label("vuln_count"))
        .outerjoin(Vulnerability, VulnSource.name == Vulnerability.source)
        .filter(VulnSource.active == True)
        .group_by(VulnSource.id)
        .all()
    )
    return [
        VulnSourceWithCount(
            id=src.id, url=src.url, name=src.name,
            source_type=src.source_type, category=src.category,
            active=src.active, last_fetched=src.last_fetched,
            vuln_count=count,
        )
        for src, count in results
    ]


@app.post("/api/sources", response_model=VulnSourceOut)
async def add_source(source_data: VulnSourceCreate, db: Session = Depends(get_db), _: None = _auth):
    existing = db.query(VulnSource).filter(VulnSource.url == source_data.url).first()
    if existing:
        if not existing.active:
            existing.active = True
            db.commit()
            db.refresh(existing)
            return VulnSourceOut.model_validate(existing)
        raise HTTPException(status_code=409, detail="Source already exists")
    source = VulnSource(
        url=source_data.url, name=source_data.name,
        source_type=source_data.source_type, category=source_data.category,
    )
    db.add(source)
    db.commit()
    db.refresh(source)
    return VulnSourceOut.model_validate(source)


@app.delete("/api/sources/{source_id}")
async def delete_source(source_id: int, db: Session = Depends(get_db), _: None = _auth):
    source = db.query(VulnSource).filter(VulnSource.id == source_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Source not found")
    source.active = False
    db.commit()
    return {"status": "ok"}


# ── SSE Stream ──

async def _sse_event_generator(request: Request, queue: asyncio.Queue) -> AsyncGenerator[str, None]:
    try:
        yield 'data: {"type": "connected"}\n\n'
        while True:
            if await request.is_disconnected():
                break
            try:
                message = await asyncio.wait_for(queue.get(), timeout=30.0)
                yield f"data: {json.dumps(message)}\n\n"
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
    except asyncio.CancelledError:
        pass


@app.get("/api/stream")
async def sse_stream(request: Request, _: None = _auth):
    client_id = str(id(request))
    queue: asyncio.Queue = asyncio.Queue(maxsize=100)
    _sse_queues[client_id] = queue

    async def cleanup_generator():
        try:
            async for chunk in _sse_event_generator(request, queue):
                yield chunk
        finally:
            _sse_queues.pop(client_id, None)

    return StreamingResponse(
        cleanup_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


async def _broadcast_new_vuln(vuln_data: dict):
    message = {"type": "new_vulnerability", "data": vuln_data}
    dead = []
    for cid, queue in _sse_queues.items():
        try:
            queue.put_nowait(message)
        except asyncio.QueueFull:
            dead.append(cid)
    for cid in dead:
        _sse_queues.pop(cid, None)


# ---------------------------------------------------------------------------
# Internal API (for poller, scorer)
# ---------------------------------------------------------------------------

@app.get("/api/internal/sources")
async def internal_list_sources(
    x_internal_secret: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    if x_internal_secret != API_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")
    results = db.query(VulnSource).filter(VulnSource.active == True).all()
    return [
        {
            "id": s.id, "url": s.url, "name": s.name,
            "source_type": s.source_type, "category": s.category,
        }
        for s in results
    ]


@app.get("/api/internal/vulnerabilities/exists")
async def internal_vuln_exists(
    cve_id: Optional[str] = Query(None),
    source_url: Optional[str] = Query(None),
    x_internal_secret: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    if x_internal_secret != API_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")
    if cve_id:
        exists = db.query(Vulnerability.id).filter(Vulnerability.cve_id == cve_id).first() is not None
    elif source_url:
        exists = db.query(Vulnerability.id).filter(Vulnerability.source_url == source_url).first() is not None
    else:
        exists = False
    return {"exists": exists}


@app.post("/api/internal/vulnerabilities")
async def internal_create_vulnerability(
    vuln_data: InternalVulnCreate,
    x_internal_secret: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    if x_internal_secret != API_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")

    # Dedup by CVE ID
    if vuln_data.cve_id:
        existing = db.query(Vulnerability).filter(Vulnerability.cve_id == vuln_data.cve_id).first()
        if existing:
            return {"id": existing.id, "created": False}

    # Dedup by source URL
    if vuln_data.source_url:
        existing = db.query(Vulnerability).filter(Vulnerability.source_url == vuln_data.source_url).first()
        if existing:
            return {"id": existing.id, "created": False}

    now = datetime.now(timezone.utc)
    vuln = Vulnerability(
        cve_id=vuln_data.cve_id,
        title=vuln_data.title,
        description=vuln_data.description,
        severity=vuln_data.severity or "none",
        cvss_score=vuln_data.cvss_score,
        cvss_vector=vuln_data.cvss_vector,
        source=vuln_data.source,
        source_url=vuln_data.source_url,
        affected_products_json=json.dumps(vuln_data.affected_products),
        references_json=json.dumps(vuln_data.references),
        published_at=vuln_data.published_at,
        created_at=now,
        updated_at=now,
    )
    db.add(vuln)
    db.commit()
    db.refresh(vuln)

    # Broadcast via SSE
    await _broadcast_new_vuln({
        "id": vuln.id,
        "cve_id": vuln.cve_id,
        "title": vuln.title,
        "severity": vuln.severity,
        "cvss_score": vuln.cvss_score,
    })

    return {"id": vuln.id, "created": True}


@app.post("/api/internal/vulnerabilities/{vuln_id}/risk")
async def internal_update_risk(
    vuln_id: int,
    risk_data: InternalRiskUpdate,
    x_internal_secret: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    if x_internal_secret != API_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.risk_score = risk_data.risk_score
    vuln.risk_tags_json = json.dumps(risk_data.risk_tags)
    vuln.risk_summary = risk_data.risk_summary
    vuln.updated_at = datetime.now(timezone.utc)
    db.commit()

    # Broadcast score update via SSE
    await _broadcast_new_vuln({
        "id": vuln.id,
        "cve_id": vuln.cve_id,
        "title": vuln.title,
        "severity": vuln.severity,
        "risk_score": vuln.risk_score,
        "type": "score_update",
    })

    return {"status": "ok"}


@app.get("/api/internal/unscored")
async def internal_get_unscored(
    limit: int = Query(10, ge=1, le=50),
    x_internal_secret: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    """Return vulnerabilities that haven't been risk-scored yet."""
    if x_internal_secret != API_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")
    results = (
        db.query(Vulnerability)
        .filter(Vulnerability.risk_score.is_(None))
        .order_by(Vulnerability.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": v.id,
            "cve_id": v.cve_id,
            "title": v.title,
            "description": v.description,
            "severity": v.severity,
            "cvss_score": v.cvss_score,
            "affected_products": json.loads(v.affected_products_json or "[]"),
        }
        for v in results
    ]
