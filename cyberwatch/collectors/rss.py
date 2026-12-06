"""RSS / Atom feeds: news sites, vendor research blogs, Reddit, mailing lists, Exploit-DB."""
from __future__ import annotations

import calendar
from datetime import datetime, timezone

import feedparser

from ..http import TIMEOUT
from ..models import NEWS, Context, Item
from ._util import clean_html


def _entry_date(entry) -> datetime | None:
    for key in ("published_parsed", "updated_parsed", "created_parsed"):
        t = entry.get(key)
        if t:
            return datetime.fromtimestamp(calendar.timegm(t), tz=timezone.utc)
    return None


def collect(cfg: dict, ctx: Context) -> list[Item]:
    resp = ctx.session.get(cfg["url"], timeout=TIMEOUT)
    resp.raise_for_status()
    feed = feedparser.parse(resp.content)
    if feed.bozo and not feed.entries:
        raise ValueError(f"unparseable feed: {feed.bozo_exception}")

    kind = cfg.get("kind", NEWS)
    max_items = int(cfg.get("max_items", 50))
    items: list[Item] = []
    for entry in feed.entries[:max_items]:
        published = _entry_date(entry)
        if published and published < ctx.since:
            continue
        title = clean_html(entry.get("title"), 300)
        link = entry.get("link", "")
        if not title or not link:
            continue
        summary = clean_html(entry.get("summary") or entry.get("description"), 600)
        items.append(Item(
            source=cfg["name"], kind=kind, title=title, url=link,
            published=published, summary=summary,
            tags=set(cfg.get("tags", [])),
        ))
    return items
