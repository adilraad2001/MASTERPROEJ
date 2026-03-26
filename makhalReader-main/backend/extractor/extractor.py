"""
VulnTracker Enricher — lightweight CVE detail enrichment service.

Fetches additional details for a vulnerability from its source URL,
extracting structured information like CVSS, affected products, and references.
"""
import json
import re
from typing import List, Optional
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="VulnTracker Enricher")

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


class EnrichRequest(BaseModel):
    cve_id: Optional[str] = None
    source_url: str
    title: str = ""
    description: str = ""


class EnrichResponse(BaseModel):
    title: str = ""
    description: str = ""
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    affected_products: List[str] = []
    references: List[dict] = []
    enrichment_failed: bool = False


def extract_text(html: str) -> str:
    try:
        soup = BeautifulSoup(html, "html.parser")
        # Remove scripts and styles
        for tag in soup(["script", "style", "nav", "header", "footer"]):
            tag.decompose()
        return soup.get_text(separator="\n", strip=True)
    except Exception:
        return ""


def extract_cves_from_text(text: str) -> List[str]:
    return list(set(re.findall(r'CVE-\d{4}-\d{4,}', text)))


def extract_cvss_from_text(text: str) -> Optional[float]:
    match = re.search(r'CVSS[:\s]*(\d+\.?\d*)\s*/?\s*10', text, re.I)
    if match:
        try:
            return float(match.group(1))
        except ValueError:
            pass
    match = re.search(r'(?:base\s+score|cvss\s+score)[:\s]*(\d+\.?\d*)', text, re.I)
    if match:
        try:
            return float(match.group(1))
        except ValueError:
            pass
    return None


def text_to_severity(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


async def fetch_page(client: httpx.AsyncClient, url: str) -> Optional[str]:
    try:
        resp = await client.get(url, headers=HEADERS, follow_redirects=True, timeout=20)
        if resp.status_code == 200:
            return resp.text
    except Exception:
        pass
    return None


@app.post("/enrich", response_model=EnrichResponse)
async def enrich(req: EnrichRequest) -> EnrichResponse:
    """Enrich a vulnerability with additional details from its source URL."""
    async with httpx.AsyncClient() as client:
        html = await fetch_page(client, req.source_url)

        if not html:
            return EnrichResponse(
                title=req.title,
                description=req.description,
                enrichment_failed=True,
            )

        text = extract_text(html)

        # Extract CVSS score if not already known
        cvss_score = extract_cvss_from_text(text)
        severity = text_to_severity(cvss_score)

        # Extract references (links from the page)
        references = []
        try:
            soup = BeautifulSoup(html, "html.parser")
            for a in soup.find_all("a", href=True):
                href = a.get("href", "")
                if href.startswith("http") and "nvd.nist.gov" in href or "cve.org" in href:
                    references.append({"url": href, "source": "enriched"})
        except Exception:
            pass

        # Extract CVE IDs mentioned
        cves = extract_cves_from_text(text)

        # Use a portion of the page text as description if we don't have one
        description = req.description
        if not description and text:
            description = text[:2000]

        return EnrichResponse(
            title=req.title,
            description=description,
            severity=severity,
            cvss_score=cvss_score,
            affected_products=[],
            references=references[:10],
            enrichment_failed=False,
        )


@app.get("/health")
async def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
