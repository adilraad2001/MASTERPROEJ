import os
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    event,
    text,
)
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DB_PATH = os.getenv("DB_PATH", "/data/vulntrack.db")
DATABASE_URL = f"sqlite:///{DB_PATH}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)


@event.listens_for(engine, "connect")
def set_wal_mode(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


class VulnSource(Base):
    """Vulnerability data source (NVD, CIRCL, DGSSI, vendor RSS, etc.)."""
    __tablename__ = "vuln_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    url = Column(String, unique=True, nullable=False)
    source_type = Column(String, nullable=False, default="rss")  # nist, circl, dgssi, rss
    category = Column(String, nullable=False, default="General")
    active = Column(Boolean, default=True, nullable=False)
    last_fetched = Column(DateTime, nullable=True)


class Vulnerability(Base):
    """Core vulnerability entity — one row per CVE or advisory."""
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, unique=True, nullable=True, index=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String, nullable=True, default="none")  # critical, high, medium, low, none
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String, nullable=True)
    source = Column(String, nullable=True)         # source name (NVD, CIRCL, etc.)
    source_url = Column(String, nullable=True)      # original advisory URL
    affected_products_json = Column(Text, default="[]", nullable=False)
    references_json = Column(Text, default="[]", nullable=False)
    status = Column(String, default="new", nullable=False)  # new, reviewing, mitigated, accepted, false_positive
    risk_score = Column(Float, nullable=True)       # LLM-assessed risk (0-10)
    risk_summary = Column(String, nullable=True)    # LLM one-line rationale
    risk_tags_json = Column(Text, default="[]", nullable=False)
    is_read = Column(Boolean, default=False, nullable=False)
    is_bookmarked = Column(Boolean, default=False, nullable=False)
    published_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False,
                        onupdate=lambda: datetime.now(timezone.utc))

    __table_args__ = (
        Index("ix_vulns_severity_created", "severity", "created_at"),
        Index("ix_vulns_status_created", "status", "created_at"),
    )


class AuthSession(Base):
    """Persistent login sessions. One row per active login."""
    __tablename__ = "auth_sessions"

    id = Column(String(64), primary_key=True)
    created_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    last_seen = Column(DateTime, nullable=True)
    user_agent = Column(String(500), nullable=True)
    remember_me = Column(Boolean, default=False, nullable=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    Base.metadata.create_all(bind=engine)
