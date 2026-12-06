"""Enrichment: CVE extraction, topic tagging, threat-actor detection, dedupe and priority scoring."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from difflib import SequenceMatcher

from .models import ADVISORY, CVE, EXPLOIT, KEV, NEWS, RANSOM, Item

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)

TAG_RULES: dict[str, str] = {
    "zero-day": r"zero[- ]?day|\b0[- ]?day\b|exploited in the wild|in-the-wild exploitation|actively exploited|under active exploitation",
    "ransomware": r"ransomware|double extortion|leak site|data extortion",
    "apt": r"\bAPT\s?\d+\b|nation[- ]state|state[- ]sponsored|state[- ]backed|cyber ?espionage|espionage campaign",
    "breach": r"data breach|breached|leaked data|data leak|exposed (?:data|records|database)|stolen data|records exposed",
    "malware": r"malware|trojan|backdoor|info[- ]?stealer|\bstealer\b|botnet|\bloader\b|rootkit|wiper|\bRAT\b|spyware|implant",
    "exploit": r"proof[- ]of[- ]concept|\bPoC\b|exploit (?:code|released|published|available)|metasploit|weaponi[sz]ed",
    "phishing": r"phishing|smishing|vishing|credential harvest|business email compromise|\bBEC\b|adversary[- ]in[- ]the[- ]middle",
    "supply-chain": r"supply[- ]chain|malicious (?:package|npm|pypi|extension|crate)|typosquat|dependency confusion|compromised (?:package|update)",
    "ddos": r"\bDDoS\b|denial[- ]of[- ]service",
    "cloud": r"\bAWS\b|\bAzure\b|\bGCP\b|Kubernetes|\bS3 bucket|Entra ID|Okta|Microsoft 365|\bM365\b",
    "ics-ot": r"\bICS\b|\bSCADA\b|\bOT\b security|operational technology|\bPLC\b|industrial control",
    "ai-security": r"\bLLM\b|prompt injection|\bAI (?:model|agent|assistant)|generative AI|jailbreak",
    "patch": r"patch(?:es|ed)? |security update|Patch Tuesday|out-of-band",
    "law-enforcement": r"arrested|indicted|sanction(?:ed|s)|takedown|seized|extradited|Europol|\bFBI\b|Operation [A-Z]",
}
_TAG_PATTERNS = {t: re.compile(p, re.I) for t, p in TAG_RULES.items()}

# Canonical actor name -> regex. Ambiguous everyday words (Play, Royal, Hive...) require "ransomware" nearby.
ACTORS: dict[str, str] = {
    # ransomware / extortion
    "LockBit": r"\bLockBit\b", "BlackCat/ALPHV": r"\bBlackCat\b|\bALPHV\b", "Clop": r"\bCl[o0]p\b",
    "Akira": r"\bAkira\b", "Play": r"\bPlay ransomware\b", "RansomHub": r"\bRansomHub\b",
    "Qilin": r"\bQilin\b|\bAgenda ransomware\b", "Black Basta": r"\bBlack ?Basta\b",
    "Medusa": r"\bMedusa(?:Locker)? ransomware\b", "Rhysida": r"\bRhysida\b", "BianLian": r"\bBianLian\b",
    "8Base": r"\b8Base\b", "Hunters International": r"\bHunters International\b", "INC Ransom": r"\bINC Ransom\b",
    "Cactus": r"\bCactus ransomware\b", "Black Suit": r"\bBlack ?Suit\b", "Interlock": r"\bInterlock ransomware\b",
    "DragonForce": r"\bDragonForce\b", "SafePay": r"\bSafePay\b", "Lynx": r"\bLynx ransomware\b",
    "Scattered Spider": r"\bScattered Spider\b|\bOcto Tempest\b|\bUNC3944\b",
    "ShinyHunters": r"\bShinyHunters\b", "Lapsus$": r"\bLapsus\$?",
    # nation-state
    "APT28 / Fancy Bear": r"\bAPT ?28\b|\bFancy Bear\b|\bForest Blizzard\b",
    "APT29 / Cozy Bear": r"\bAPT ?29\b|\bCozy Bear\b|\bMidnight Blizzard\b|\bNobelium\b",
    "Sandworm": r"\bSandworm\b|\bAPT ?44\b|\bSeashell Blizzard\b",
    "Turla": r"\bTurla\b|\bSecret Blizzard\b",
    "Lazarus": r"\bLazarus\b|\bDiamond Sleet\b|\bTraderTraitor\b",
    "Kimsuky": r"\bKimsuky\b|\bAPT ?43\b|\bEmerald Sleet\b",
    "Andariel": r"\bAndariel\b|\bOnyx Sleet\b",
    "Volt Typhoon": r"\bVolt Typhoon\b", "Salt Typhoon": r"\bSalt Typhoon\b", "Flax Typhoon": r"\bFlax Typhoon\b",
    "Silk Typhoon / Hafnium": r"\bSilk Typhoon\b|\bHafnium\b",
    "APT41": r"\bAPT ?41\b|\bWinnti\b|\bBrass Typhoon\b",
    "Mustang Panda": r"\bMustang Panda\b",
    "MuddyWater": r"\bMuddyWater\b|\bMango Sandstorm\b",
    "APT33 / APT35": r"\bAPT ?3[35]\b|\bCharming Kitten\b|\bPeach Sandstorm\b|\bMint Sandstorm\b",
    # crime
    "FIN7": r"\bFIN7\b", "TA505": r"\bTA505\b", "Evil Corp": r"\bEvil Corp\b",
}
_ACTOR_PATTERNS = {name: re.compile(p, re.I) for name, p in ACTORS.items()}
# Generic tracker designations (UNC, Storm-, TA, generic APTnn not in the list above)
_GENERIC_ACTOR = re.compile(r"\b(UNC\d{3,5}|Storm-\d{4}|TA\d{3,4}|APT ?\d{1,3}|FIN\d{1,2})\b")


def extract_cves(text: str) -> list[str]:
    seen: dict[str, None] = {}
    for y, n in CVE_RE.findall(text or ""):
        seen[f"CVE-{y}-{n}"] = None
    return list(seen)


def tag_item(item: Item) -> None:
    text = f"{item.title} {item.summary}"
    for cve in extract_cves(text):
        if cve not in item.cves:
            item.cves.append(cve)
    for tag, pat in _TAG_PATTERNS.items():
        if pat.search(text):
            item.tags.add(tag)
    if item.cves:
        item.tags.add("vulnerability")
    for name, pat in _ACTOR_PATTERNS.items():
        if pat.search(text):
            item.actors.add(name)
    known_lower = " ".join(item.actors).lower().replace(" ", "")
    for g in _GENERIC_ACTOR.findall(text):
        norm = g.replace(" ", "").upper().replace("STORM-", "Storm-")
        if norm.lower() not in known_lower:
            item.actors.add(norm)
    if item.actors and item.kind != RANSOM and not item.tags & {"ransomware"}:
        item.tags.add("threat-actor")
    if item.kind == EXPLOIT:
        item.tags.add("exploit")


def _norm_title(t: str) -> str:
    return re.sub(r"[^a-z0-9 ]", "", t.lower())


def dedupe(items: list[Item], threshold: float = 0.82) -> list[Item]:
    """Drop exact uid duplicates, then merge near-identical news headlines from different outlets."""
    by_uid: dict[str, Item] = {}
    for it in items:
        if it.uid in by_uid:
            by_uid[it.uid].tags |= it.tags
            continue
        by_uid[it.uid] = it

    result: list[Item] = []
    news_kept: list[tuple[str, Item]] = []
    for it in by_uid.values():
        if it.kind != NEWS:
            result.append(it)
            continue
        nt = _norm_title(it.title)
        dup_of = None
        for kept_norm, kept in news_kept:
            same_cves = it.cves and set(it.cves) == set(kept.cves)
            if same_cves or SequenceMatcher(None, nt, kept_norm).ratio() >= threshold:
                if kept.source != it.source:
                    dup_of = kept
                    break
        if dup_of:
            if it.source not in dup_of.also_reported_by:
                dup_of.also_reported_by.append(it.source)
            dup_of.tags |= it.tags
            dup_of.actors |= it.actors
            for c in it.cves:
                if c not in dup_of.cves:
                    dup_of.cves.append(c)
        else:
            news_kept.append((nt, it))
            result.append(it)
    return result


def cve_mention_counts(items: list[Item]) -> Counter:
    """How many distinct sources talk about each CVE (news/advisories/exploits/KEV)."""
    sources: dict[str, set[str]] = defaultdict(set)
    for it in items:
        if it.kind == CVE:
            continue
        for c in it.cves:
            sources[c].add(it.source)
            for s in it.also_reported_by:
                sources[c].add(s)
    return Counter({c: len(s) for c, s in sources.items()})


def score(items: list[Item], kev_ids: set[str], weights: dict | None = None) -> None:
    w = {"kev": 6, "zero_day": 4, "in_kev": 3, "cvss_crit": 4, "cvss_high": 2, "exploit": 2,
         "ransomware": 1.5, "actor": 1, "supply_chain": 1.5, "per_extra_source": 1.5, "base": 1}
    w.update(weights or {})
    mentions = cve_mention_counts(items)
    for it in items:
        s = w["base"]
        if it.kind == KEV:
            s += w["kev"]
        if any(c in kev_ids for c in it.cves) or it.extra.get("cisa_kev"):
            it.tags.add("actively-exploited")
            if it.kind != KEV:
                s += w["in_kev"]
        if "zero-day" in it.tags:
            s += w["zero_day"]
        if it.cvss is not None:
            s += w["cvss_crit"] if it.cvss >= 9.0 else w["cvss_high"] if it.cvss >= 7.0 else 0
        if "exploit" in it.tags:
            s += w["exploit"]
        if "ransomware" in it.tags and it.kind != RANSOM:
            s += w["ransomware"]
        if it.kind != RANSOM:
            s += w["actor"] * min(len(it.actors), 3)
        if "supply-chain" in it.tags or it.kind == ADVISORY:
            s += w["supply_chain"] if "malware" in it.tags else 0.5
        extra_sources = len(it.also_reported_by)
        if it.cves:
            extra_sources = max(extra_sources, max(mentions.get(c, 0) for c in it.cves) - 1)
        s += w["per_extra_source"] * min(extra_sources, 4)
        it.score = s


def enrich(items: list[Item], kev_ids: set[str], weights: dict | None = None) -> list[Item]:
    for it in items:
        tag_item(it)
    items = dedupe(items)
    score(items, kev_ids, weights)
    items.sort(key=lambda i: (i.score, i.published.timestamp() if i.published else 0), reverse=True)
    return items
