"""Orchestration: collect (in parallel) -> enrich -> filter seen -> report -> email."""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import enrich, mailer, report
from .collectors import REGISTRY
from .http import DEFAULT_UA, make_session
from .models import Context, Item, SourceResult
from .store import SeenStore

log = logging.getLogger("cyberwatch")


def load_config(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _run_source(src: dict, ctx: Context) -> tuple[list[Item], SourceResult]:
    t0 = time.monotonic()
    try:
        fn = REGISTRY[src["type"]]
        items = fn(src, ctx)
        return items, SourceResult(src["name"], True, len(items), seconds=time.monotonic() - t0)
    except Exception as e:  # one broken source must never kill the digest
        log.warning("source %s failed: %s", src.get("name"), e)
        return [], SourceResult(src.get("name", "?"), False, 0, f"{type(e).__name__}: {e}",
                                time.monotonic() - t0)


def collect_all(cfg: dict, ctx: Context) -> tuple[list[Item], list[SourceResult]]:
    sources = [s for s in cfg.get("sources", []) if s.get("enabled", True)]
    unknown = [s["name"] for s in sources if s.get("type") not in REGISTRY]
    if unknown:
        raise ValueError(f"unknown source type for: {unknown}")

    items: list[Item] = []
    results: list[SourceResult] = []
    # KEV first: its catalogue is used to flag every other item.
    first = [s for s in sources if s["type"] == "kev"]
    rest = [s for s in sources if s["type"] != "kev"]
    for s in first:
        its, res = _run_source(s, ctx)
        items += its
        results.append(res)

    workers = int(cfg.get("settings", {}).get("workers", 8))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(_run_source, s, ctx): s for s in rest}
        for f in as_completed(futs):
            its, res = f.result()
            items += its
            results.append(res)
            log.info("%-28s %s %4d items  %.1fs", res.name, "ok  " if res.ok else "FAIL", res.count, res.seconds)
    return items, results


def run(config_path: str, hours: float | None = None, send_email: bool = True,
        include_seen: bool = False, out_dir: str | None = None) -> dict:
    cfg = load_config(config_path)
    st = cfg.get("settings", {})
    hours = hours or float(st.get("lookback_hours", 24))
    now = datetime.now(timezone.utc)
    ctx = Context(session=make_session(st.get("user_agent") or DEFAULT_UA),
                  since=now - timedelta(hours=hours), now=now, settings=st)

    raw, results = collect_all(cfg, ctx)
    log.info("collected %d raw items from %d sources", len(raw), len(results))

    items = enrich.enrich(raw, ctx.kev_ids, cfg.get("scoring"))

    store = SeenStore(st.get("db_path", "data/seen.sqlite3"))
    try:
        new_items = items if include_seen else store.filter_new(items)
        log.info("%d items after dedupe, %d new since last run", len(items), len(new_items))

        rep = report.build(new_items, results, ctx.since, now, cfg.get("report_limits"))
        paths = report.save(rep, new_items, out_dir or st.get("output_dir", "reports"))
        log.info("report written: %s", paths["html"])

        sent_to: list[str] = []
        min_items = int(st.get("min_items_to_send", 1))
        if send_email and len(new_items) >= min_items:
            attach = [paths["html"]] + ([paths["json"]] if st.get("attach_json") else [])
            sent_to = mailer.send(rep.subject, report.render_html(rep), report.render_text(rep), attach)
            log.info("email sent to %s", ", ".join(sent_to))
        elif send_email:
            log.info("only %d new items (< %d); email skipped", len(new_items), min_items)

        # mark as seen only after the report succeeded (and email, if requested)
        store.mark(new_items)
        store.prune(int(st.get("seen_retention_days", 90)))
    finally:
        store.close()
    return {"paths": paths, "items": len(new_items), "sent_to": sent_to, "subject": rep.subject}
