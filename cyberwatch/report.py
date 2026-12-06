"""Turn enriched items into report sections and render HTML / plain text / JSON."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .enrich import cve_mention_counts
from .models import ADVISORY, CVE, EXPLOIT, KEV, NEWS, RANSOM, Item, SourceResult

TEMPLATES = Path(__file__).parent / "templates"


@dataclass
class Report:
    generated: datetime
    since: datetime
    top: list[Item]
    kev: list[Item]
    zero_days: list[Item]
    critical_cves: list[Item]
    total_cves: int
    trending_cves: list[tuple[str, int, Item | None]]
    ransomware_groups: list[tuple[str, int, list[str]]]
    ransomware_total: int
    actor_mentions: list[tuple[str, int]]
    advisories: list[Item]
    exploits: list[Item]
    news_by_topic: dict[str, list[Item]]
    sources: list[SourceResult]
    stats: dict[str, int]

    @property
    def subject(self) -> str:
        bits = []
        if self.kev:
            bits.append(f"{len(self.kev)} new KEV")
        if self.zero_days:
            bits.append(f"{len(self.zero_days)} zero-day")
        if self.critical_cves:
            bits.append(f"{sum(1 for c in self.critical_cves if (c.cvss or 0) >= 9)} critical CVEs")
        if self.ransomware_total:
            bits.append(f"{self.ransomware_total} ransomware victims")
        summary = " · ".join(bits) or "quiet period"
        return f"[CyberWatch] {self.generated:%Y-%m-%d} — {summary}"


TOPIC_ORDER = ["zero-day", "ransomware", "threat-actor", "apt", "breach", "vulnerability", "malware",
               "supply-chain", "phishing", "cloud", "ics-ot", "ai-security", "law-enforcement", "ddos"]


def build(items: list[Item], sources: list[SourceResult], since: datetime, now: datetime,
          limits: dict | None = None) -> Report:
    lim = {"top": 10, "cves": 25, "news_per_topic": 8, "advisories": 15, "exploits": 10,
           "ransom_groups": 12, "kev": 30}
    lim.update(limits or {})

    by_kind: dict[str, list[Item]] = {}
    for it in items:
        by_kind.setdefault(it.kind, []).append(it)

    cves_all = sorted(by_kind.get(CVE, []), key=lambda i: (i.cvss or 0, i.score), reverse=True)
    cve_index = {i.cves[0]: i for i in cves_all if i.cves}
    for i in by_kind.get(KEV, []):
        cve_index.setdefault(i.cves[0], i)

    # Top stories: stories/exploits/advisories (KEV & CVE records have their own sections),
    # one entry per CVE so the same bug isn't listed three times.
    top: list[Item] = []
    covered: set[str] = set()
    for i in items:
        if i.kind in (RANSOM, CVE, KEV):
            continue
        if i.cves and set(i.cves) <= covered:
            continue
        top.append(i)
        covered.update(i.cves)
        if len(top) >= lim["top"]:
            break
    top_ids = {i.uid for i in top}

    zero_days = [i for i in items if "zero-day" in i.tags and i.kind in (NEWS, EXPLOIT, ADVISORY)]

    mentions = cve_mention_counts(items)
    trending = [(c, n, cve_index.get(c)) for c, n in mentions.most_common(15) if n >= 2]

    victims = by_kind.get(RANSOM, [])
    group_counter: Counter = Counter()
    group_victims: dict[str, list[str]] = {}
    for v in victims:
        g = v.extra.get("group", "unknown")
        group_counter[g] += 1
        label = v.extra.get("victim", "")
        if v.extra.get("country"):
            label += f" ({v.extra['country']})"
        group_victims.setdefault(g, []).append(label)
    ransomware_groups = [(g, n, group_victims[g][:5]) for g, n in group_counter.most_common(lim["ransom_groups"])]

    actor_counter: Counter = Counter()
    for it in items:
        if it.kind != RANSOM:
            actor_counter.update(it.actors)

    news_by_topic: dict[str, list[Item]] = {}
    placed: set[str] = set(top_ids) | {i.uid for i in zero_days}
    for topic in TOPIC_ORDER + ["other"]:
        bucket = []
        for it in items:
            if it.kind != NEWS or it.uid in placed:
                continue
            if topic == "other" or topic in it.tags:
                bucket.append(it)
                placed.add(it.uid)
            if len(bucket) >= lim["news_per_topic"]:
                break
        if bucket:
            news_by_topic[topic] = bucket

    stats = {
        "total": len(items),
        "news": len(by_kind.get(NEWS, [])),
        "cves": len(cves_all),
        "critical": sum(1 for c in cves_all if (c.cvss or 0) >= 9),
        "kev": len(by_kind.get(KEV, [])),
        "victims": len(victims),
        "advisories": len(by_kind.get(ADVISORY, [])),
        "sources_ok": sum(1 for s in sources if s.ok),
        "sources_total": len(sources),
    }
    return Report(
        generated=now, since=since, top=top,
        kev=by_kind.get(KEV, [])[: lim["kev"]],
        zero_days=zero_days[:10],
        critical_cves=cves_all[: lim["cves"]], total_cves=len(cves_all),
        trending_cves=trending,
        ransomware_groups=ransomware_groups, ransomware_total=len(victims),
        actor_mentions=actor_counter.most_common(12),
        advisories=by_kind.get(ADVISORY, [])[: lim["advisories"]],
        exploits=by_kind.get(EXPLOIT, [])[: lim["exploits"]],
        news_by_topic=news_by_topic, sources=sources, stats=stats,
    )


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters["dt"] = lambda d, f="%Y-%m-%d %H:%M": d.strftime(f) if d else "—"
    return env


def render_html(report: Report) -> str:
    return _env().get_template("report.html.j2").render(r=report)


def render_text(report: Report) -> str:
    return _env().get_template("report.txt.j2").render(r=report)


def save(report: Report, items: list[Item], out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = report.generated.strftime("%Y-%m-%d_%H%M")
    paths = {
        "html": out / f"cyberwatch_{stamp}.html",
        "txt": out / f"cyberwatch_{stamp}.txt",
        "json": out / f"cyberwatch_{stamp}.json",
    }
    paths["html"].write_text(render_html(report), encoding="utf-8")
    paths["txt"].write_text(render_text(report), encoding="utf-8")
    paths["json"].write_text(json.dumps({
        "generated": report.generated.isoformat(), "since": report.since.isoformat(),
        "stats": report.stats,
        "sources": [s.__dict__ for s in report.sources],
        "items": [i.to_dict() for i in items],
    }, indent=2, default=str), encoding="utf-8")
    return paths
