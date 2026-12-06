from __future__ import annotations

import re
from datetime import datetime, timezone

from bs4 import BeautifulSoup

_WS = re.compile(r"\s+")


def clean_html(text: str | None, limit: int = 500) -> str:
    if not text:
        return ""
    plain = BeautifulSoup(text, "html.parser").get_text(" ")
    plain = _WS.sub(" ", plain).strip()
    if len(plain) > limit:
        plain = plain[: limit - 1].rsplit(" ", 1)[0] + "…"
    return plain


def parse_dt(value: str | None) -> datetime | None:
    """Parse the ISO-ish timestamps the APIs return; always returns tz-aware UTC."""
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.fromisoformat(v) if fmt is None else datetime.strptime(v, fmt)
            break
        except ValueError:
            continue
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
