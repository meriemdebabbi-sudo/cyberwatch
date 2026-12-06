"""NVD CVE API 2.0 - newly published CVEs with CVSS scores.

Docs: https://nvd.nist.gov/developers/vulnerabilities
Without an API key NVD allows ~5 requests / 30 s, so we sleep between pages.
Get a free key at https://nvd.nist.gov/developers/request-an-api-key (env NVD_API_KEY).
"""
from __future__ import annotations

import os
import time

from ..models import CVE, Context, Item
from ._util import clean_html, parse_dt

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000


def _best_cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    """Return the highest (score, severity, vector) across CVSS v4/v3.1/v3.0/v2."""
    best: tuple[float | None, str | None, str | None] = (None, None, None)
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []) or []:
            data = m.get("cvssData", {})
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or m.get("baseSeverity")
            if score is not None and (best[0] is None or score > best[0]):
                best = (float(score), sev, data.get("vectorString"))
        if best[0] is not None and key != "cvssMetricV40":
            break  # prefer the newest scoring system that has data
    return best


def collect(cfg: dict, ctx: Context) -> list[Item]:
    headers = {}
    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    min_cvss = float(cfg.get("min_cvss", 7.0))
    include_unscored = bool(cfg.get("include_unscored", False))

    fmt = "%Y-%m-%dT%H:%M:%S.000"
    params = {
        "pubStartDate": ctx.since.strftime(fmt),
        "pubEndDate": ctx.now.strftime(fmt),
        "resultsPerPage": PAGE,
        "startIndex": 0,
    }
    items: list[Item] = []
    while True:
        resp = ctx.session.get(URL, params=params, headers=headers, timeout=90)
        resp.raise_for_status()
        data = resp.json()
        for v in data.get("vulnerabilities", []):
            cve = v.get("cve", {})
            cve_id = cve.get("id")
            if not cve_id or cve.get("vulnStatus") == "Rejected":
                continue
            score, sev, vector = _best_cvss(cve.get("metrics", {}))
            if score is None and not include_unscored:
                continue
            if score is not None and score < min_cvss:
                continue
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            cwes = sorted({
                d.get("value") for w in cve.get("weaknesses", []) for d in w.get("description", [])
                if d.get("value", "").startswith("CWE-")
            })
            items.append(Item(
                source=cfg["name"], kind=CVE,
                title=cve_id,
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                published=parse_dt(cve.get("published")),
                summary=clean_html(desc, 500),
                cves=[cve_id], cvss=score, severity=(sev or "").upper() or None,
                extra={"uid_key": f"cve|{cve_id}", "vector": vector, "cwes": cwes,
                       "status": cve.get("vulnStatus"),
                       "cisa_kev": bool(cve.get("cisaExploitAdd"))},
            ))
        total = data.get("totalResults", 0)
        params["startIndex"] += PAGE
        if params["startIndex"] >= total:
            break
        time.sleep(0.8 if api_key else 6.5)
    return items
