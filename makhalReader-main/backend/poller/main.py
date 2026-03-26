import asyncio
import os
import re
from datetime import datetime, timedelta, timezone

import feedparser
import httpx
import structlog
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from tenacity import retry, stop_after_attempt, wait_exponential

logger = structlog.get_logger()

API_BASE = "http://api:8000"
SCORER_BASE = "http://scorer:8002"
API_SECRET = os.getenv("API_SECRET", "changeme")
FETCH_INTERVAL_MINUTES = int(os.getenv("FETCH_INTERVAL_MINUTES", "30"))
SCORE_DELAY_SECONDS = float(os.getenv("SCORE_DELAY_SECONDS", "2.0"))
MAX_NEW_PER_SOURCE = int(os.getenv("MAX_NEW_ARTICLES_PER_FEED", "20"))

INTERNAL_HEADERS = {"X-Internal-Secret": API_SECRET, "Content-Type": "application/json"}

_score_semaphore = asyncio.Semaphore(1)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
async def fetch_sources(client: httpx.AsyncClient) -> list:
    resp = await client.get(f"{API_BASE}/api/internal/sources", headers=INTERNAL_HEADERS, timeout=30)
    resp.raise_for_status()
    return resp.json()


@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
async def check_vuln_exists(client: httpx.AsyncClient, cve_id: str = None, source_url: str = None) -> bool:
    params = {}
    if cve_id:
        params["cve_id"] = cve_id
    elif source_url:
        params["source_url"] = source_url
    resp = await client.get(
        f"{API_BASE}/api/internal/vulnerabilities/exists",
        params=params, headers=INTERNAL_HEADERS, timeout=10,
    )
    resp.raise_for_status()
    return resp.json().get("exists", False)


@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
async def create_vuln(client: httpx.AsyncClient, payload: dict) -> dict:
    resp = await client.post(
        f"{API_BASE}/api/internal/vulnerabilities",
        json=payload, headers=INTERNAL_HEADERS, timeout=30,
    )
    resp.raise_for_status()
    return resp.json()


async def score_vuln_rate_limited(client: httpx.AsyncClient, vuln_id: int, title: str, description: str,
                                   severity: str, cvss_score: float, affected_products: list):
    async with _score_semaphore:
        try:
            resp = await client.post(
                f"{SCORER_BASE}/score",
                json={
                    "vuln_id": vuln_id,
                    "title": title,
                    "description": description or "",
                    "severity": severity or "none",
                    "cvss_score": cvss_score,
                    "affected_products": affected_products,
                },
                timeout=120,
            )
            resp.raise_for_status()
        finally:
            await asyncio.sleep(SCORE_DELAY_SECONDS)


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

def cvss_to_severity(score: float | None) -> str:
    if score is None:
        return "none"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


# ---------------------------------------------------------------------------
# Source-specific polling
# ---------------------------------------------------------------------------

async def poll_nist(client: httpx.AsyncClient, source: dict):
    """Poll NVD API v2.0 for recent CVEs."""
    log = logger.bind(source=source["name"])
    log.info("Polling NVD")

    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=24)
    params = {
        "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
        "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
        "resultsPerPage": MAX_NEW_PER_SOURCE,
    }

    nvd_api_key = os.getenv("NVD_API_KEY", "")
    headers = {}
    if nvd_api_key:
        headers["apiKey"] = nvd_api_key

    try:
        resp = await client.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params=params, headers=headers, timeout=60,
        )
        if not resp.is_success:
            log.error("NVD API error", status=resp.status_code)
            return

        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        log.info(f"NVD returned {len(vulns)} CVEs")

        new_count = 0
        for item in vulns:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue

            try:
                if await check_vuln_exists(client, cve_id=cve_id):
                    continue
            except Exception:
                continue

            # Extract CVSS
            cvss_score = None
            cvss_vector = None
            metrics = cve.get("metrics", {})
            for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if key in metrics and metrics[key]:
                    cvss_data = metrics[key][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    cvss_vector = cvss_data.get("vectorString")
                    break

            # Extract description
            descriptions = cve.get("descriptions", [])
            desc = ""
            for d in descriptions:
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            if not desc and descriptions:
                desc = descriptions[0].get("value", "")

            # Extract affected products (CPE)
            affected = []
            configs = cve.get("configurations", [])
            for config in configs:
                for node in config.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        criteria = match.get("criteria", "")
                        if criteria:
                            parts = criteria.split(":")
                            if len(parts) >= 5:
                                affected.append(f"{parts[3]}:{parts[4]}")

            # References
            refs = []
            for ref in cve.get("references", []):
                refs.append({"url": ref.get("url", ""), "source": ref.get("source", "")})

            published = cve.get("published")
            published_dt = None
            if published:
                try:
                    published_dt = datetime.fromisoformat(published.replace("Z", "+00:00")).isoformat()
                except Exception:
                    pass

            payload = {
                "cve_id": cve_id,
                "title": f"{cve_id}: {desc[:120]}..." if len(desc) > 120 else f"{cve_id}: {desc}" if desc else cve_id,
                "description": desc,
                "severity": cvss_to_severity(cvss_score),
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "source": "NVD",
                "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "affected_products": affected[:20],
                "references": refs[:10],
                "published_at": published_dt,
            }

            try:
                result = await create_vuln(client, payload)
                if result.get("created"):
                    new_count += 1
                    await score_vuln_rate_limited(
                        client, result["id"], payload["title"],
                        desc, payload["severity"], cvss_score, affected,
                    )
            except Exception as e:
                log.error("Failed to store NVD CVE", cve_id=cve_id, error=str(e))

        log.info(f"NVD done: {new_count} new CVEs")

    except Exception as e:
        log.error("NVD polling failed", error=str(e))


async def poll_circl(client: httpx.AsyncClient, source: dict):
    """Poll CIRCL CVE API for recent CVEs."""
    log = logger.bind(source=source["name"])
    log.info("Polling CIRCL")

    try:
        resp = await client.get("https://cve.circl.lu/api/last/30", timeout=30)
        if not resp.is_success:
            log.error("CIRCL API error", status=resp.status_code)
            return

        cves = resp.json()
        log.info(f"CIRCL returned {len(cves)} CVEs")

        new_count = 0
        for cve in cves[:MAX_NEW_PER_SOURCE]:
            cve_id = cve.get("id", "")
            if not cve_id:
                continue

            try:
                if await check_vuln_exists(client, cve_id=cve_id):
                    continue
            except Exception:
                continue

            desc = cve.get("summary", "")
            cvss_score = cve.get("cvss")
            try:
                cvss_score = float(cvss_score) if cvss_score else None
            except (TypeError, ValueError):
                cvss_score = None

            affected = []
            for product in cve.get("vulnerable_product", [])[:20]:
                affected.append(product)

            refs = []
            for ref in cve.get("references", [])[:10]:
                refs.append({"url": ref, "source": "CIRCL"})

            published_dt = None
            pub = cve.get("Published")
            if pub:
                try:
                    published_dt = datetime.fromisoformat(pub.replace("Z", "+00:00")).isoformat()
                except Exception:
                    pass

            payload = {
                "cve_id": cve_id,
                "title": f"{cve_id}: {desc[:120]}..." if len(desc) > 120 else f"{cve_id}: {desc}" if desc else cve_id,
                "description": desc,
                "severity": cvss_to_severity(cvss_score),
                "cvss_score": cvss_score,
                "source": "CIRCL",
                "source_url": f"https://cve.circl.lu/cve/{cve_id}",
                "affected_products": affected,
                "references": refs,
                "published_at": published_dt,
            }

            try:
                result = await create_vuln(client, payload)
                if result.get("created"):
                    new_count += 1
                    await score_vuln_rate_limited(
                        client, result["id"], payload["title"],
                        desc, payload["severity"], cvss_score, affected,
                    )
            except Exception as e:
                log.error("Failed to store CIRCL CVE", cve_id=cve_id, error=str(e))

        log.info(f"CIRCL done: {new_count} new CVEs")

    except Exception as e:
        log.error("CIRCL polling failed", error=str(e))


async def poll_rss_advisory(client: httpx.AsyncClient, source: dict):
    """Poll an RSS-based security advisory feed."""
    log = logger.bind(source=source["name"])
    log.info("Polling RSS advisory")

    try:
        parsed = await asyncio.to_thread(feedparser.parse, source["url"])
    except Exception as e:
        log.error("Failed to parse feed", error=str(e))
        return

    new_count = 0
    for entry in parsed.entries[:MAX_NEW_PER_SOURCE]:
        if new_count >= MAX_NEW_PER_SOURCE:
            break

        url = getattr(entry, "link", None)
        if not url:
            continue

        title = getattr(entry, "title", "") or ""
        summary = getattr(entry, "summary", "") or ""

        # Try to extract CVE ID from title or summary
        cve_match = re.search(r'CVE-\d{4}-\d{4,}', f"{title} {summary}")
        cve_id = cve_match.group(0) if cve_match else None

        # Check existence
        try:
            if cve_id and await check_vuln_exists(client, cve_id=cve_id):
                continue
            elif not cve_id and await check_vuln_exists(client, source_url=url):
                continue
        except Exception:
            continue

        # Try to determine severity from title/summary
        severity = "none"
        text_lower = f"{title} {summary}".lower()
        if "critical" in text_lower:
            severity = "critical"
        elif "high" in text_lower:
            severity = "high"
        elif "medium" in text_lower or "moderate" in text_lower:
            severity = "medium"
        elif "low" in text_lower:
            severity = "low"

        # Try to extract CVSS from text
        cvss_score = None
        cvss_match = re.search(r'CVSS[:\s]*(\d+\.?\d*)', f"{title} {summary}", re.I)
        if cvss_match:
            try:
                cvss_score = float(cvss_match.group(1))
                severity = cvss_to_severity(cvss_score)
            except ValueError:
                pass

        published_dt = None
        if hasattr(entry, "published_parsed") and entry.published_parsed:
            try:
                published_dt = datetime(*entry.published_parsed[:6], tzinfo=timezone.utc).isoformat()
            except Exception:
                pass

        # Clean HTML from summary
        clean_summary = re.sub(r'<[^>]+>', '', summary).strip()

        payload = {
            "cve_id": cve_id,
            "title": title or "Untitled Advisory",
            "description": clean_summary[:2000] if clean_summary else None,
            "severity": severity,
            "cvss_score": cvss_score,
            "source": source["name"],
            "source_url": url,
            "affected_products": [],
            "references": [{"url": url, "source": source["name"]}],
            "published_at": published_dt,
        }

        try:
            result = await create_vuln(client, payload)
            if result.get("created"):
                new_count += 1
                await score_vuln_rate_limited(
                    client, result["id"], title,
                    clean_summary, severity, cvss_score, [],
                )
        except Exception as e:
            log.error("Failed to store RSS advisory", url=url, error=str(e))

    log.info(f"RSS done ({source['name']}): {new_count} new advisories")


# ---------------------------------------------------------------------------
# Main poll orchestrator
# ---------------------------------------------------------------------------

async def process_source(client: httpx.AsyncClient, source: dict):
    source_type = source.get("source_type", "rss")
    if source_type == "nist":
        await poll_nist(client, source)
    elif source_type == "circl":
        await poll_circl(client, source)
    elif source_type == "dgssi":
        await poll_rss_advisory(client, source)  # DGSSI treated as RSS
    else:
        await poll_rss_advisory(client, source)


async def poll_all_sources():
    logger.info("Starting vulnerability poll cycle")
    async with httpx.AsyncClient() as client:
        try:
            sources = await fetch_sources(client)
        except Exception as e:
            logger.error("Failed to fetch sources", error=str(e))
            return

        for source in sources:
            try:
                await process_source(client, source)
            except Exception as e:
                logger.error("Source processing failed", source=source.get("name"), error=str(e))

    logger.info("Poll cycle complete")


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------

async def wait_for_api():
    logger.info("Waiting for API to be ready...")
    await asyncio.sleep(10)
    for attempt in range(30):
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{API_BASE}/api/health", timeout=5)
                if resp.status_code == 200:
                    logger.info("API is ready")
                    return
        except Exception:
            pass
        logger.info(f"API not ready, retry {attempt + 1}/30...")
        await asyncio.sleep(5)
    logger.error("API never became ready")


async def main():
    await wait_for_api()

    scheduler = AsyncIOScheduler()
    scheduler.add_job(
        poll_all_sources,
        "interval",
        minutes=FETCH_INTERVAL_MINUTES,
        id="poll_vulns",
        next_run_time=datetime.now(),
    )
    scheduler.start()
    logger.info(f"Scheduler running, interval={FETCH_INTERVAL_MINUTES}min")

    try:
        while True:
            await asyncio.sleep(3600)
    except (KeyboardInterrupt, SystemExit):
        scheduler.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
