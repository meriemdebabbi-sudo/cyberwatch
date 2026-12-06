"""Generic CSS-selector scraper for forums / sites without an RSS feed.

Config example:
  - name: Some Forum
    type: html
    url: https://forum.example.com/c/security/latest
    item_selector: "tr.topic-list-item"
    title_selector: "a.title"
    link_selector: "a.title"        # optional, defaults to title_selector
    summary_selector: ".excerpt"    # optional
    base_url: https://forum.example.com

Respect each site's robots.txt and terms of service. Items without dates are kept;
the seen-store prevents them being re-sent on later runs.
"""
from __future__ import annotations

from urllib.parse import urljoin

from bs4 import BeautifulSoup

from ..http import TIMEOUT
from ..models import NEWS, Context, Item
from ._util import clean_html


def collect(cfg: dict, ctx: Context) -> list[Item]:
    resp = ctx.session.get(cfg["url"], timeout=TIMEOUT)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")
    base = cfg.get("base_url", cfg["url"])
    items: list[Item] = []
    for node in soup.select(cfg["item_selector"])[: int(cfg.get("max_items", 40))]:
        t = node.select_one(cfg["title_selector"])
        if not t:
            continue
        link_node = node.select_one(cfg.get("link_selector", cfg["title_selector"]))
        href = link_node.get("href") if link_node else None
        if not href:
            continue
        summary = ""
        if cfg.get("summary_selector"):
            s = node.select_one(cfg["summary_selector"])
            summary = clean_html(s.get_text(" ") if s else "", 400)
        items.append(Item(
            source=cfg["name"], kind=cfg.get("kind", NEWS),
            title=clean_html(t.get_text(" "), 300), url=urljoin(base, href),
            summary=summary, tags=set(cfg.get("tags", [])),
        ))
    return items
