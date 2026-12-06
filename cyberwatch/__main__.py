"""CLI entry point.

  python -m cyberwatch run                 # collect, build report, email it
  python -m cyberwatch run --no-email      # just write the report to ./reports
  python -m cyberwatch run --hours 72      # wider lookback window
  python -m cyberwatch demo                # render a sample report offline (no network)
  python -m cyberwatch test-email          # check SMTP settings
  python -m cyberwatch sources             # check every source and show item counts
"""
from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timedelta, timezone

try:
    from dotenv import load_dotenv
except ImportError:  # optional
    load_dotenv = None


def main(argv: list[str] | None = None) -> int:
    if load_dotenv:
        load_dotenv()
    p = argparse.ArgumentParser(prog="cyberwatch", description="Cybersecurity threat-intel digest")
    p.add_argument("-c", "--config", default="config.yaml")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="collect, report and email")
    r.add_argument("--hours", type=float, help="lookback window (default from config)")
    r.add_argument("--no-email", action="store_true")
    r.add_argument("--include-seen", action="store_true", help="include items already reported")
    r.add_argument("--out", help="output directory")

    d = sub.add_parser("demo", help="render a sample report from built-in data (offline)")
    d.add_argument("--out", default="reports")
    d.add_argument("--email", action="store_true", help="also email the demo report")

    sub.add_parser("test-email", help="send a short test email")
    s = sub.add_parser("sources", help="test every source and print counts")
    s.add_argument("--hours", type=float, default=24)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S")

    if args.cmd == "run":
        from .pipeline import run
        res = run(args.config, hours=args.hours, send_email=not args.no_email,
                  include_seen=args.include_seen, out_dir=args.out)
        print(f"\n{res['subject']}\n  items: {res['items']}\n  html:  {res['paths']['html']}")
        if res["sent_to"]:
            print(f"  sent:  {', '.join(res['sent_to'])}")
        return 0

    if args.cmd == "demo":
        from . import mailer, report
        from .demo import demo_items
        from .enrich import enrich
        items, results, kev_ids = demo_items()
        items = enrich(items, kev_ids)
        now = datetime.now(timezone.utc)
        rep = report.build(items, results, now - timedelta(hours=24), now)
        paths = report.save(rep, items, args.out)
        print(f"{rep.subject}\n  html: {paths['html']}")
        if args.email:
            print("  sent:", ", ".join(mailer.send(rep.subject, report.render_html(rep),
                                                   report.render_text(rep), [paths["html"]])))
        return 0

    if args.cmd == "test-email":
        from . import mailer
        to = mailer.send("[CyberWatch] SMTP test", "<p>CyberWatch SMTP settings work ✅</p>",
                         "CyberWatch SMTP settings work.")
        print("test email sent to", ", ".join(to))
        return 0

    if args.cmd == "sources":
        from .http import DEFAULT_UA, make_session
        from .models import Context
        from .pipeline import collect_all, load_config
        cfg = load_config(args.config)
        now = datetime.now(timezone.utc)
        ctx = Context(make_session(cfg.get("settings", {}).get("user_agent") or DEFAULT_UA),
                      since=now - timedelta(hours=args.hours), now=now)
        _, results = collect_all(cfg, ctx)
        bad = 0
        for r_ in sorted(results, key=lambda x: x.name):
            print(f"{'OK  ' if r_.ok else 'FAIL'} {r_.name:30} {r_.count:5d}  {r_.error}")
            bad += not r_.ok
        return 1 if bad else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
