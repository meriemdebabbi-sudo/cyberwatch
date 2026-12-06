"""ransomware.live - aggregates victim posts from ransomware leak sites.

The public API has changed shape over time (v1 vs v2), so field access is defensive and the
endpoint is configurable. Note: this only reads ransomware.live's own public API; it never
touches leak sites directly.
"""
from __future__ import annotations

from ..http import TIMEOUT
from ..models import RANSOM, Context, Item
from ._util import clean_html, parse_dt

DEFAULT_URL = "https://api.ransomware.live/v2/recentvictims"


def _first(d: dict, *keys, default=""):
    for k in keys:
        v = d.get(k)
        if v not in (None, ""):
            return v
    return default


def collect(cfg: dict, ctx: Context) -> list[Item]:
    resp = ctx.session.get(cfg.get("url", DEFAULT_URL), timeout=TIMEOUT,
                           headers={"Accept": "application/json"})
    resp.raise_for_status()
    data = resp.json()
    if isinstance(data, dict):
        data = data.get("victims") or data.get("data") or []

    items: list[Item] = []
    for v in data:
        published = parse_dt(_first(v, "discovered", "attackdate", "published", "date"))
        if published and published < ctx.since:
            continue
        group = str(_first(v, "group", "group_name", default="unknown")).strip()
        victim = str(_first(v, "victim", "post_title", "name", default="(unnamed victim)")).strip()
        country = _first(v, "country", default="")
        sector = _first(v, "activity", "sector", default="")
        url = _first(v, "url", "permalink", default="") or f"https://www.ransomware.live/group/{group.lower()}"
        items.append(Item(
            source=cfg["name"], kind=RANSOM,
            title=f"{group}: {victim}",
            url=url, published=published,
            summary=clean_html(_first(v, "description", default=""), 300),
            tags={"ransomware"}, actors={group},
            extra={"uid_key": f"ransom|{group}|{victim}".lower(), "group": group,
                   "victim": victim, "country": country, "sector": sector,
                   "website": _first(v, "website", "domain", default="")},
        ))
    return items
