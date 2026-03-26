import json
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, model_validator


# ---------------------------------------------------------------------------
# Vulnerability Source schemas
# ---------------------------------------------------------------------------

class VulnSourceCreate(BaseModel):
    url: str
    name: str
    source_type: str = "rss"
    category: str = "General"


class VulnSourceOut(BaseModel):
    id: int
    url: str
    name: str
    source_type: str
    category: str
    active: bool
    last_fetched: Optional[datetime] = None

    model_config = {"from_attributes": True}


class VulnSourceWithCount(VulnSourceOut):
    vuln_count: int = 0


# ---------------------------------------------------------------------------
# Vulnerability schemas
# ---------------------------------------------------------------------------

class VulnerabilityOut(BaseModel):
    id: int
    cve_id: Optional[str] = None
    title: str
    description: Optional[str] = None
    severity: Optional[str] = "none"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    source: Optional[str] = None
    source_url: Optional[str] = None
    affected_products_json: str = "[]"
    references_json: str = "[]"
    status: str = "new"
    risk_score: Optional[float] = None
    risk_summary: Optional[str] = None
    risk_tags_json: str = "[]"
    is_read: bool = False
    is_bookmarked: bool = False
    published_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    # Computed
    affected_products: List[str] = []
    references: List[dict] = []
    risk_tags: List[str] = []

    model_config = {"from_attributes": True}

    @model_validator(mode="after")
    def parse_json_fields(self) -> "VulnerabilityOut":
        try:
            self.affected_products = json.loads(self.affected_products_json or "[]")
        except Exception:
            self.affected_products = []
        try:
            self.references = json.loads(self.references_json or "[]")
        except Exception:
            self.references = []
        try:
            self.risk_tags = json.loads(self.risk_tags_json or "[]")
        except Exception:
            self.risk_tags = []
        return self


class VulnerabilityListItem(BaseModel):
    id: int
    cve_id: Optional[str] = None
    title: str
    severity: Optional[str] = "none"
    cvss_score: Optional[float] = None
    source: Optional[str] = None
    status: str = "new"
    risk_score: Optional[float] = None
    risk_summary: Optional[str] = None
    risk_tags_json: str = "[]"
    is_read: bool = False
    is_bookmarked: bool = False
    published_at: Optional[datetime] = None
    created_at: datetime

    # Computed
    risk_tags: List[str] = []

    model_config = {"from_attributes": True}

    @model_validator(mode="after")
    def parse_json_fields(self) -> "VulnerabilityListItem":
        try:
            self.risk_tags = json.loads(self.risk_tags_json or "[]")
        except Exception:
            self.risk_tags = []
        return self


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

class SeverityCount(BaseModel):
    severity: str
    count: int


class DashboardStats(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int
    new_today: int
    unreviewed: int
    by_severity: List[SeverityCount] = []


# ---------------------------------------------------------------------------
# Internal service schemas
# ---------------------------------------------------------------------------

class InternalVulnCreate(BaseModel):
    cve_id: Optional[str] = None
    title: str
    description: Optional[str] = None
    severity: Optional[str] = "none"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    source: Optional[str] = None
    source_url: Optional[str] = None
    affected_products: List[str] = []
    references: List[dict] = []
    published_at: Optional[datetime] = None


class InternalRiskUpdate(BaseModel):
    risk_score: float
    risk_tags: List[str] = []
    risk_summary: Optional[str] = None
