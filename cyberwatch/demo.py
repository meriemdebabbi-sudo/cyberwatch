"""Offline SAMPLE data so you can preview the report layout without network access.
All CVE numbers, vendors, victims and stories here are fictional placeholders."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .models import ADVISORY, CVE, EXPLOIT, KEV, NEWS, RANSOM, Item, SourceResult


def demo_items() -> tuple[list[Item], list[SourceResult], set[str]]:
    now = datetime.now(timezone.utc)
    h = lambda n: now - timedelta(hours=n)  # noqa: E731
    items = [
        Item("CISA KEV", KEV, "CVE-2026-90001 — Acme SecureGate VPN Authentication Bypass",
             "https://nvd.nist.gov/vuln/detail/CVE-2026-90001", h(5),
             "Acme SecureGate VPN contains an authentication bypass that allows a remote attacker to gain admin access.",
             ["CVE-2026-90001"], {"actively-exploited"},
             extra={"uid_key": "kev|CVE-2026-90001", "vendor": "Acme", "product": "SecureGate VPN",
                    "due_date": (now + timedelta(days=21)).strftime("%Y-%m-%d")}),
        Item("CISA KEV", KEV, "CVE-2026-90044 — Contoso FileShare Deserialization",
             "https://nvd.nist.gov/vuln/detail/CVE-2026-90044", h(5),
             "Contoso FileShare deserialization of untrusted data allows remote code execution.",
             ["CVE-2026-90044"], {"actively-exploited", "ransomware"},
             extra={"uid_key": "kev|CVE-2026-90044", "vendor": "Contoso", "product": "FileShare",
                    "due_date": (now + timedelta(days=21)).strftime("%Y-%m-%d")}),
        Item("NVD", CVE, "CVE-2026-90001", "https://nvd.nist.gov/vuln/detail/CVE-2026-90001", h(30),
             "Authentication bypass in Acme SecureGate VPN before 9.4.2 allows unauthenticated remote admin access.",
             ["CVE-2026-90001"], cvss=9.8, severity="CRITICAL", extra={"uid_key": "cve|CVE-2026-90001"}),
        Item("NVD", CVE, "CVE-2026-90107", "https://nvd.nist.gov/vuln/detail/CVE-2026-90107", h(12),
             "SQL injection in Example CMS plugin 'FormBuilder' up to 3.1.0 allows unauthenticated data extraction.",
             ["CVE-2026-90107"], cvss=9.1, severity="CRITICAL", extra={"uid_key": "cve|CVE-2026-90107"}),
        Item("NVD", CVE, "CVE-2026-90112", "https://nvd.nist.gov/vuln/detail/CVE-2026-90112", h(9),
             "Heap overflow in libsample image parser could allow code execution via a crafted file.",
             ["CVE-2026-90112"], cvss=8.1, severity="HIGH", extra={"uid_key": "cve|CVE-2026-90112"}),
        Item("NVD", CVE, "CVE-2026-90130", "https://nvd.nist.gov/vuln/detail/CVE-2026-90130", h(3),
             "Improper access control in Northwind router web UI allows privilege escalation.",
             ["CVE-2026-90130"], cvss=7.5, severity="HIGH", extra={"uid_key": "cve|CVE-2026-90130"}),
        Item("The Hacker News (sample)", NEWS, "Acme SecureGate VPN zero-day exploited in the wild by Volt Typhoon",
             "https://example.com/news/acme-vpn-zero-day", h(6),
             "Attackers are actively exploiting CVE-2026-90001, a critical authentication bypass, to plant web shells on edge devices."),
        Item("BleepingComputer (sample)", NEWS, "Acme SecureGate VPN zero-day exploited in attacks by Volt Typhoon",
             "https://example.com/bc/acme-vpn", h(7),
             "Acme urges customers to patch CVE-2026-90001 immediately as exploitation is confirmed."),
        Item("SecurityWeek (sample)", NEWS, "Akira ransomware abuses Contoso FileShare flaw CVE-2026-90044",
             "https://example.com/sw/akira-fileshare", h(10),
             "The Akira ransomware gang is exploiting a deserialization bug for initial access, followed by data extortion."),
        Item("Krebs on Security (sample)", NEWS, "Retailer confirms data breach affecting 2 million customers",
             "https://example.com/krebs/retail-breach", h(14),
             "Stolen data includes names, emails and partial card numbers; ShinyHunters claimed the attack on a leak site."),
        Item("The Record (sample)", NEWS, "Europol takedown disrupts infostealer botnet infrastructure",
             "https://example.com/record/takedown", h(18),
             "Law enforcement seized 300 servers used by an infostealer malware operation; two suspects arrested."),
        Item("Unit 42 (sample)", NEWS, "APT29 phishing campaign targets diplomats with malicious RDP files",
             "https://example.com/unit42/apt29", h(20),
             "Midnight Blizzard sent spear-phishing emails with signed RDP configuration files to government entities."),
        Item("Dark Reading (sample)", NEWS, "Prompt injection flaw in AI coding assistant leaks secrets",
             "https://example.com/dr/ai-prompt-injection", h(8),
             "Researchers showed how an LLM agent could be tricked into exfiltrating API keys from a repository."),
        Item("r/netsec (sample)", NEWS, "Write-up: chaining two bugs in Northwind routers (CVE-2026-90130)",
             "https://example.com/reddit/northwind", h(4),
             "Detailed analysis with proof-of-concept for a privilege escalation in Northwind router firmware."),
        Item("Exploit-DB (sample)", EXPLOIT, "Example CMS FormBuilder 3.1.0 - Unauthenticated SQL Injection",
             "https://example.com/edb/52001", h(11), "PoC for CVE-2026-90107."),
        Item("GitHub Advisories", ADVISORY, "Malicious code in npm package left-padd (typosquat)",
             "https://github.com/advisories/GHSA-xxxx-demo-0001", h(9),
             "The package contains a credential stealer that exfiltrates environment variables.",
             tags={"supply-chain", "malware"}, severity="CRITICAL",
             extra={"uid_key": "ghsa|demo1", "ghsa": "GHSA-xxxx-demo-0001", "packages": ["npm:left-padd"]}),
        Item("GitHub Advisories", ADVISORY, "Remote code execution in sample-yaml-parser",
             "https://github.com/advisories/GHSA-xxxx-demo-0002", h(15), "Unsafe load allows RCE.",
             ["CVE-2026-90112"], {"supply-chain"}, cvss=8.1, severity="HIGH",
             extra={"uid_key": "ghsa|demo2", "ghsa": "GHSA-xxxx-demo-0002", "packages": ["pip:sample-yaml-parser"]}),
    ]
    victims = [("Akira", "Example Manufacturing", "US"), ("Akira", "Demo Logistics", "DE"),
               ("Akira", "Sample Dental Group", "US"), ("Qilin", "Placeholder Hospital", "FR"),
               ("Qilin", "Fictional Law LLP", "UK"), ("SafePay", "Test Retail Ltd", "AU"),
               ("Play", "Mock Engineering", "CA")]
    for i, (g, v, c) in enumerate(victims):
        items.append(Item("ransomware.live", RANSOM, f"{g}: {v}", f"https://example.com/rl/{i}", h(2 + i),
                          tags={"ransomware"}, actors={g},
                          extra={"uid_key": f"ransom|{g}|{v}", "group": g, "victim": v, "country": c}))
    results = [SourceResult(n, True, c, seconds=s) for n, c, s in [
        ("CISA KEV", 2, 0.4), ("NVD", 4, 7.2), ("GitHub Advisories", 2, 1.1), ("ransomware.live", 7, 0.9),
        ("The Hacker News", 1, 0.6), ("BleepingComputer", 1, 0.7), ("SecurityWeek", 1, 0.5)]]
    results.append(SourceResult("Example broken feed", False, 0, "HTTPError: 503 Service Unavailable", 9.0))
    return items, results, {"CVE-2026-90001", "CVE-2026-90044"}
