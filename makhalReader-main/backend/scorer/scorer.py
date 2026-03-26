import json
import os
import re
from typing import List, Optional

import httpx
from fastapi import FastAPI
from pydantic import BaseModel

from prompt import SYSTEM_PROMPT

app = FastAPI(title="VulnTracker Risk Scorer")

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")
SCORER_MODEL = os.getenv("SCORER_MODEL", "google/gemini-flash-1.5")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://host-gateway:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "mistral")
API_BASE = "http://api:8000"
API_SECRET = os.getenv("API_SECRET", "changeme")

INTERNAL_HEADERS = {"X-Internal-Secret": API_SECRET, "Content-Type": "application/json"}


class ScoreRequest(BaseModel):
    vuln_id: int
    title: str
    description: str = ""
    severity: str = "none"
    cvss_score: Optional[float] = None
    affected_products: List[str] = []


class RiskResult(BaseModel):
    risk_score: float
    risk_tags: List[str] = []
    risk_summary: str = ""


def extract_json_from_text(text: str) -> Optional[dict]:
    text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    patterns = [
        r"```json\s*([\s\S]*?)\s*```",
        r"```\s*([\s\S]*?)\s*```",
        r"\{[\s\S]*\}",
    ]
    for pattern in patterns:
        matches = re.findall(pattern, text, re.DOTALL)
        for match in matches:
            try:
                return json.loads(match if pattern == r"\{[\s\S]*\}" else match)
            except json.JSONDecodeError:
                obj_match = re.search(r"\{[\s\S]*\}", match)
                if obj_match:
                    try:
                        return json.loads(obj_match.group())
                    except json.JSONDecodeError:
                        continue
    return None


def validate_risk_result(data: dict) -> RiskResult:
    score = data.get("risk_score", 5)
    try:
        score = float(score)
        score = max(0.0, min(10.0, score))
    except (TypeError, ValueError):
        score = 5.0

    tags = data.get("risk_tags", [])
    if not isinstance(tags, list):
        tags = []
    tags = [str(t) for t in tags[:5]]

    summary = data.get("risk_summary", "")
    if not isinstance(summary, str):
        summary = str(summary)

    return RiskResult(risk_score=score, risk_tags=tags, risk_summary=summary)


async def score_with_openrouter(client: httpx.AsyncClient, user_message: str) -> Optional[RiskResult]:
    if not OPENROUTER_API_KEY or not OPENROUTER_API_KEY.startswith("sk-"):
        return None

    try:
        resp = await client.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {OPENROUTER_API_KEY}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/vulntracker",
                "X-Title": "VulnTracker",
            },
            json={
                "model": SCORER_MODEL,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_message},
                ],
                "temperature": 0.3,
                "max_tokens": 512,
            },
            timeout=60,
        )
        if not resp.is_success:
            print(f"OpenRouter error {resp.status_code}: {resp.text[:500]}")
            return None
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        parsed = extract_json_from_text(content)
        if parsed:
            return validate_risk_result(parsed)
        print(f"OpenRouter: could not parse JSON: {content[:200]}")
    except Exception as e:
        print(f"OpenRouter scoring failed: {e}")
    return None


async def score_with_ollama(client: httpx.AsyncClient, user_message: str) -> Optional[RiskResult]:
    if not OLLAMA_URL:
        return None

    try:
        resp = await client.post(
            f"{OLLAMA_URL}/api/chat",
            json={
                "model": OLLAMA_MODEL,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_message},
                ],
                "stream": False,
                "options": {"temperature": 0.3, "num_predict": 512},
            },
            timeout=120,
        )
        if not resp.is_success:
            print(f"Ollama error {resp.status_code}: {resp.text[:300]}")
            return None
        data = resp.json()
        content = data["message"]["content"]
        parsed = extract_json_from_text(content)
        if parsed:
            return validate_risk_result(parsed)
        print(f"Ollama: could not parse JSON: {content[:200]}")
    except Exception as e:
        print(f"Ollama scoring failed: {e}")
    return None


@app.post("/score")
async def score_vulnerability(req: ScoreRequest):
    result: Optional[RiskResult] = None

    async with httpx.AsyncClient() as client:
        # Build user message
        products = ", ".join(req.affected_products[:10]) if req.affected_products else "Not specified"
        user_message = (
            f"CVE/Advisory: {req.title}\n\n"
            f"Severity: {req.severity} | CVSS: {req.cvss_score or 'N/A'}\n\n"
            f"Affected products: {products}\n\n"
            f"Description:\n{(req.description or '')[:3000]}"
        )

        # Try OpenRouter first
        if OPENROUTER_API_KEY and OPENROUTER_API_KEY.startswith("sk-"):
            result = await score_with_openrouter(client, user_message)

        # Fallback to Ollama
        if result is None:
            result = await score_with_ollama(client, user_message)

        # Default fallback
        if result is None:
            result = RiskResult(
                risk_score=5.0,
                risk_tags=[],
                risk_summary="Risk scoring unavailable: no LLM service reachable.",
            )

        # Post result back to API
        try:
            resp = await client.post(
                f"{API_BASE}/api/internal/vulnerabilities/{req.vuln_id}/risk",
                json={
                    "risk_score": result.risk_score,
                    "risk_tags": result.risk_tags,
                    "risk_summary": result.risk_summary,
                },
                headers=INTERNAL_HEADERS,
                timeout=30,
            )
            resp.raise_for_status()
        except Exception as e:
            print(f"Failed to post risk score to API: {e}")
            raise

    return {"status": "ok", "risk_score": result.risk_score}


@app.get("/health")
async def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8002)
