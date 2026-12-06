"""Collector registry. Each collector: collect(source_cfg: dict, ctx: Context) -> list[Item]."""
from __future__ import annotations

from typing import Callable

from ..models import Context, Item
from . import github_advisories, html_scraper, kev, nvd, ransomware_live, rss

Collector = Callable[[dict, Context], list[Item]]

REGISTRY: dict[str, Collector] = {
    "rss": rss.collect,
    "nvd": nvd.collect,
    "kev": kev.collect,
    "github_advisories": github_advisories.collect,
    "ransomware_live": ransomware_live.collect,
    "html": html_scraper.collect,
}
