"""GitHub Advisory Database - open-source package vulns and malicious packages (supply chain).

Docs: https://docs.github.com/en/rest/security-advisories/global-advisories
Works unauthenticated (60 req/h); set GITHUB_TOKEN for 5000 req/h.
"""
from __future__ import annotations

import os

from ..http import TIMEOUT
from ..models import ADVISORY, Context, Item
from ._util import clean_html, parse_dt

URL = "https://api.github.com/advisories"
SEV_RANK = {"low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}


def _score(adv: dict) -> float | None:
    sevs = adv.get("cvss_severities") or {}
    for k in ("cvss_v4", "cvss_v3"):
        s = (sevs.get(k) or {}).get("score")
        if s:
            return float(s)
    s = (adv.get("cvss") or {}).get("score")
    return float(s) if s else None


def collect(cfg: dict, ctx: Context) -> list[Item]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    min_rank = SEV_RANK.get(cfg.get("min_severity", "high"), 3)

    items: list[Item] = []
    for adv_type in cfg.get("types", ["reviewed", "malware"]):
        params = {
            "type": adv_type,
            "published": f">={ctx.since.strftime('%Y-%m-%d')}",
            "per_page": 100, "sort": "published", "direction": "desc",
        }
        resp = ctx.session.get(URL, params=params, headers=headers, timeout=TIMEOUT)
        resp.raise_for_status()
        for adv in resp.json():
            sev = (adv.get("severity") or "unknown").lower()
            is_malware = adv_type == "malware"
            if not is_malware and SEV_RANK.get(sev, 0) < min_rank:
                continue
            pkgs = sorted({
                f"{(v.get('package') or {}).get('ecosystem', '?')}:{(v.get('package') or {}).get('name', '?')}"
                for v in adv.get("vulnerabilities") or []
            })
            tags = {"supply-chain"} | ({"malware"} if is_malware else set())
            cve_id = adv.get("cve_id")
            items.append(Item(
                source=cfg["name"], kind=ADVISORY,
                title=(adv.get("summary") or adv.get("ghsa_id", "")).strip(),
                url=adv.get("html_url", ""),
                published=parse_dt(adv.get("published_at")),
                summary=clean_html(adv.get("description"), 400),
                cves=[cve_id] if cve_id else [],
                cvss=_score(adv), severity=sev.upper(), tags=tags,
                extra={"uid_key": f"ghsa|{adv.get('ghsa_id')}", "ghsa": adv.get("ghsa_id"),
                       "packages": pkgs[:8], "advisory_type": adv_type},
            ))
    return items
