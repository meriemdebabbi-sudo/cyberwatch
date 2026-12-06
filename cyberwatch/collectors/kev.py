"""CISA Known Exploited Vulnerabilities catalogue - the best public signal of in-the-wild exploitation.

Also loads the full catalogue into ctx.kev_ids so every other item mentioning a KEV CVE gets flagged.
"""
from __future__ import annotations

from ..http import TIMEOUT
from ..models import KEV, Context, Item
from ._util import parse_dt

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def collect(cfg: dict, ctx: Context) -> list[Item]:
    resp = ctx.session.get(cfg.get("url", URL), timeout=TIMEOUT)
    resp.raise_for_status()
    vulns = resp.json().get("vulnerabilities", [])
    ctx.kev_ids.update(v["cveID"] for v in vulns if v.get("cveID"))

    since_date = ctx.since.date()
    items: list[Item] = []
    for v in vulns:
        added = parse_dt(v.get("dateAdded"))
        if not added or added.date() < since_date:
            continue
        cve_id = v["cveID"]
        tags = {"actively-exploited"}
        if (v.get("knownRansomwareCampaignUse") or "").lower() == "known":
            tags.add("ransomware")
        items.append(Item(
            source=cfg["name"], kind=KEV,
            title=f"{cve_id} — {v.get('vulnerabilityName', '').strip()}",
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            published=added,
            summary=v.get("shortDescription", ""),
            cves=[cve_id], tags=tags,
            extra={
                "uid_key": f"kev|{cve_id}",
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "due_date": v.get("dueDate"),
                "required_action": v.get("requiredAction"),
                "ransomware_use": v.get("knownRansomwareCampaignUse"),
            },
        ))
    return items
