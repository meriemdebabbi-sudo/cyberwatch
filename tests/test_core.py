from datetime import datetime, timedelta, timezone

from cyberwatch import report
from cyberwatch.collectors import kev, nvd, rss
from cyberwatch.demo import demo_items
from cyberwatch.enrich import dedupe, enrich, extract_cves, tag_item
from cyberwatch.models import CVE, NEWS, Context, Item
from cyberwatch.store import SeenStore

NOW = datetime.now(timezone.utc)


def test_extract_cves_normalises_and_dedupes():
    assert extract_cves("see cve-2026-1234 and CVE-2026-1234, CVE-2025-123456") == [
        "CVE-2026-1234", "CVE-2025-123456"]


def test_tagging_and_actors():
    it = Item("x", NEWS, "Volt Typhoon exploits zero-day CVE-2026-1111 in VPN",
              "u", NOW, "nation-state hackers deploy a backdoor")
    tag_item(it)
    assert {"zero-day", "apt", "malware", "vulnerability", "threat-actor"} <= it.tags
    assert "Volt Typhoon" in it.actors and it.cves == ["CVE-2026-1111"]


def test_ambiguous_group_names_need_context():
    it = Item("x", NEWS, "Let's play a game: royal flush", "u", NOW)
    tag_item(it)
    assert not it.actors


def test_dedupe_merges_cross_source_headlines():
    a = Item("A", NEWS, "Acme VPN zero-day exploited in the wild", "u1", NOW)
    b = Item("B", NEWS, "Acme VPN zero-day exploited in the wild!", "u2", NOW)
    out = dedupe([a, b])
    assert len(out) == 1 and out[0].also_reported_by == ["B"]


def test_kev_item_outranks_plain_news():
    items, _, kev_ids = demo_items()
    ranked = enrich(items, kev_ids)
    assert ranked[0].score > ranked[-1].score
    acme = [i for i in ranked if i.kind == NEWS and "CVE-2026-90001" in i.cves][0]
    assert "actively-exploited" in acme.tags and acme.also_reported_by


def test_report_renders(tmp_path):
    items, results, kev_ids = demo_items()
    items = enrich(items, kev_ids)
    rep = report.build(items, results, NOW - timedelta(hours=24), NOW)
    paths = report.save(rep, items, tmp_path)
    html = paths["html"].read_text()
    assert "Actively exploited" in html and "CVE-2026-90044" in html and "Akira" in html
    assert "KEV" in rep.subject


def test_seen_store(tmp_path):
    st = SeenStore(tmp_path / "s.db")
    a, b = Item("s", NEWS, "a", "ua"), Item("s", NEWS, "b", "ub")
    st.mark([a])
    assert [i.title for i in st.filter_new([a, b])] == ["b"]


class _Resp:
    def __init__(self, payload=None, content=b""):
        self._p, self.content, self.text = payload, content, content.decode() if content else ""
    def raise_for_status(self): pass
    def json(self): return self._p


class _Sess:
    def __init__(self, resp): self.resp = resp
    def get(self, *a, **k): return self.resp


def test_nvd_parser_picks_best_cvss():
    payload = {"totalResults": 2, "vulnerabilities": [
        {"cve": {"id": "CVE-2026-1", "published": NOW.isoformat(), "descriptions": [{"lang": "en", "value": "bad"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
        {"cve": {"id": "CVE-2026-2", "published": NOW.isoformat(), "descriptions": [],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 4.0, "baseSeverity": "MEDIUM"}}]}}},
    ]}
    ctx = Context(_Sess(_Resp(payload)), since=NOW - timedelta(days=1), now=NOW)
    out = nvd.collect({"name": "NVD", "min_cvss": 7}, ctx)
    assert [i.title for i in out] == ["CVE-2026-1"] and out[0].kind == CVE and out[0].cvss == 9.8


def test_kev_parser_filters_by_date_and_fills_catalogue():
    payload = {"vulnerabilities": [
        {"cveID": "CVE-2026-5", "dateAdded": NOW.strftime("%Y-%m-%d"), "vulnerabilityName": "X",
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2020-1", "dateAdded": "2020-01-01", "vulnerabilityName": "old"},
    ]}
    ctx = Context(_Sess(_Resp(payload)), since=NOW - timedelta(days=1), now=NOW)
    out = kev.collect({"name": "KEV"}, ctx)
    assert len(out) == 1 and "ransomware" in out[0].tags and ctx.kev_ids == {"CVE-2026-5", "CVE-2020-1"}


def test_rss_parser():
    pub = NOW.strftime("%a, %d %b %Y %H:%M:%S +0000")
    xml = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
      <item><title>New &lt;b&gt;ransomware&lt;/b&gt; strain</title><link>https://e.com/1</link>
      <pubDate>{pub}</pubDate><description>&lt;p&gt;Hello&lt;/p&gt;</description></item>
      <item><title>Old</title><link>https://e.com/2</link><pubDate>Mon, 01 Jan 2001 00:00:00 +0000</pubDate></item>
      </channel></rss>""".encode()
    ctx = Context(_Sess(_Resp(content=xml)), since=NOW - timedelta(days=1), now=NOW)
    out = rss.collect({"name": "feed", "url": "x"}, ctx)
    assert [i.title for i in out] == ["New ransomware strain"] and out[0].summary == "Hello"
