# CyberWatch — automated cybersecurity threat digest

Collects the latest security news, vulnerabilities and threat activity from ~30 open sources, tags and ranks it, builds an HTML report and emails it to you.

## What it collects

| Source type | Examples | What you get |
|---|---|---|
| `kev` | CISA Known Exploited Vulnerabilities | CVEs **actively exploited in the wild** (the "patch now" list) |
| `nvd` | NVD CVE API 2.0 | New High/Critical CVEs with CVSS scores and CWEs |
| `github_advisories` | GitHub Advisory DB | Package vulns and **malicious npm/PyPI packages** (supply chain) |
| `ransomware_live` | ransomware.live API | Leak-site victim posts, grouped by ransomware group |
| `rss` | THN, BleepingComputer, Krebs, SecurityWeek, The Record, CISA, SANS ISC, CERT-FR, Project Zero, Unit 42, Talos, Securelist, ESET, Check Point, r/netsec, r/blueteamsec, Full Disclosure, oss-security, Exploit-DB | News, research, forum threads, PoCs |
| `html` | any site without a feed | CSS-selector scraper for forums |

## How it processes the data

1. **Collect**: sources run in parallel. A broken source is logged under *Source health* and never stops the report.
2. **Enrich** (`enrich.py`):
   - extracts CVE IDs from every text
   - tags each item with topics: zero-day, ransomware, apt, breach, malware, exploit, phishing, supply-chain, cloud, ics-ot, ai-security, law-enforcement
   - detects about 45 named threat actors (LockBit, Akira, Qilin, Scattered Spider, APT28/29, Lazarus, Volt/Salt Typhoon…) plus generic tracker IDs (UNCxxxx, Storm-xxxx, TAxxx)
   - flags any item that mentions a CVE in the CISA KEV catalogue as **actively-exploited**
3. **Dedupe**: merges the same story from different outlets into one item ("+ BleepingComputer").
4. **Score**: ranks by KEV status, zero-day, CVSS, public exploits, actors, and how many sources cover the same CVE (trending).
5. **Remember**: SQLite (`data/seen.sqlite3`) keeps track of what was already sent, so each email only contains new items.
6. **Report**: the email has these sections: Top stories · Actively exploited (KEV) · Zero-days · Trending CVEs · Critical CVEs · Ransomware & threat groups · Supply chain · Exploits/PoCs · News by topic · Source health. You get an HTML email, a plain-text fallback, the HTML report as an attachment, and a JSON archive in `reports/`.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                     # then edit it
```

**Gmail:** turn on 2-Step Verification, then create an **App Password** (Google Account → Security → App passwords). Put it in `SMTP_PASSWORD`. Your normal Gmail password will not work.

Optional but recommended:
- `NVD_API_KEY` (free) raises the NVD limit from 5 to 50 requests per 30 s
- `GITHUB_TOKEN` (any token, no scopes) raises the GitHub limit from 60 to 5000 requests per hour

## Usage

```bash
python -m cyberwatch demo                 # preview the report with sample data (no network)
python -m cyberwatch test-email           # check SMTP settings
python -m cyberwatch sources              # check that every source is reachable
python -m cyberwatch run --no-email       # real run, just write reports/…html
python -m cyberwatch run                  # real run + email
python -m cyberwatch run --hours 72       # e.g. Monday catch-up
```

## Scheduling

**Linux/macOS cron** (daily 07:00):
```
0 7 * * * cd /path/to/cyberwatch && .venv/bin/python -m cyberwatch run >> data/cron.log 2>&1
```
**Windows:** Task Scheduler → action `python -m cyberwatch run`, start in = project folder.

**GitHub Actions (free, no server):** push the repo (private is fine) and add the secrets listed in `.github/workflows/daily-report.yml`. It runs every day at 06:00 UTC, and you can also start it by hand from the Actions tab.

## Deployment (GitHub Actions)

This repository runs itself on GitHub's free runners, so no PC or server needs to stay on.

- **Workflow:** `.github/workflows/daily-report.yml` ("CyberWatch daily digest").
- **When:** every day at 06:00 UTC (`cron: "0 6 * * *"`). Start it by hand from the Actions tab or with `gh workflow run "CyberWatch daily digest"`.
- **What it does:** installs the dependencies, restores the "already reported" database from the Actions cache, runs `python -m cyberwatch run` (collect → build report → email), saves the database again, and attaches the HTML/TXT/JSON report to the run as an artifact for 14 days.
- **Credentials:** stored only as encrypted repository secrets (Settings → Secrets and variables → Actions): `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM`, `MAIL_TO`, plus optional `NVD_API_KEY` and `GH_ADVISORY_TOKEN`. GitHub Advisories use the workflow's built-in token by default. `.env` is for local runs only and is git-ignored.
- **Keep-alive:** GitHub disables scheduled workflows in public repos after 60 days without activity. A small `keepalive` job, which has only the `actions: write` permission, re-enables the workflow through the GitHub API on each scheduled run. This resets the timer without making commits or using a third-party action.
- **Change the time:** edit the `cron` line. It is in **UTC**, so `0 6 * * *` = 07:00 in UTC+1. Scheduled runs may start a few minutes late when GitHub is busy.
- **Known limitation:** Reddit usually blocks requests from GitHub's servers, so the Reddit feeds may show `FAIL` in the logs. The other sources and the email are not affected.

## Customising

- **Add a feed:** add one line under `sources:` in `config.yaml`.
- **Scrape a forum:** copy the disabled `Example forum` block and set the CSS selectors.
- **Add a new source type:** write `collect(cfg, ctx) -> list[Item]` in `cyberwatch/collectors/` and register it in `collectors/__init__.py`.
- **Track more groups or keywords:** edit `ACTORS` / `TAG_RULES` in `enrich.py`.
- **Change ranking:** use the `scoring:` block in `config.yaml`.

## Ideas for extending the project
- EPSS scores (api.first.org) to rank CVEs by exploit probability
- Filter by your own tech stack (vendors/products you run) and send instant alerts for matches
- A Telegram/Slack/Discord bot as an extra delivery channel
- An LLM-written executive summary at the top of the report
- MITRE ATT&CK technique extraction (Txxxx IDs)

## Notes
Uses open sources only. Respect each site's robots.txt and terms of service and keep the request rate low. Reddit and some sites may rate-limit or block unauthenticated clients. Dark-web forums and leak sites are deliberately out of scope; ransomware.live is used as the aggregator instead.

## Tests
```bash
pip install pytest && python -m pytest -q
```
