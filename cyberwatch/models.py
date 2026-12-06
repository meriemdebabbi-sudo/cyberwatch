"""Core data model shared by collectors, enrichment and reporting."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import requests

# Item kinds
NEWS = "news"          # articles, blog posts, forum threads
CVE = "cve"            # NVD vulnerability records
KEV = "kev"            # CISA Known Exploited Vulnerabilities
ADVISORY = "advisory"  # GitHub / vendor package advisories
RANSOM = "ransomware"  # leak-site victim posts
EXPLOIT = "exploit"    # public exploits / PoCs


@dataclass
class Item:
    source: str
    kind: str
    title: str
    url: str
    published: datetime | None = None
    summary: str = ""
    cves: list[str] = field(default_factory=list)
    tags: set[str] = field(default_factory=set)
    actors: set[str] = field(default_factory=set)
    cvss: float | None = None
    severity: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    score: float = 0.0
    also_reported_by: list[str] = field(default_factory=list)

    @property
    def uid(self) -> str:
        key = self.extra.get("uid_key") or f"{self.kind}|{self.url or self.title}"
        return hashlib.sha1(key.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "uid": self.uid,
            "source": self.source,
            "kind": self.kind,
            "title": self.title,
            "url": self.url,
            "published": self.published.isoformat() if self.published else None,
            "summary": self.summary,
            "cves": self.cves,
            "tags": sorted(self.tags),
            "actors": sorted(self.actors),
            "cvss": self.cvss,
            "severity": self.severity,
            "score": round(self.score, 2),
            "also_reported_by": self.also_reported_by,
            "extra": {k: v for k, v in self.extra.items() if k != "uid_key"},
        }


@dataclass
class Context:
    """Shared state handed to every collector."""
    session: requests.Session
    since: datetime
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    kev_ids: set[str] = field(default_factory=set)   # full KEV catalogue, filled by kev collector
    settings: dict[str, Any] = field(default_factory=dict)


@dataclass
class SourceResult:
    name: str
    ok: bool
    count: int = 0
    error: str = ""
    seconds: float = 0.0
