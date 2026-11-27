#!/usr/bin/env python3
"""Local personalized cyber threat intel dashboard.

Pulls open-source threat intel (security news RSS, CISA KEV, NVD, abuse.ch),
scores it against profile.json, and serves a dashboard at http://127.0.0.1:8765.
Standard library only (Python 3.7+). Optional: set NVD_API_KEY for higher NVD rate limits.
"""
import concurrent.futures as cf
import datetime as dt
import email.utils
import html
import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
RAW_PATH = os.path.join(HERE, "raw_cache.json")
PROFILE_PATH = os.path.join(HERE, "profile.json")
HOST, PORT = "127.0.0.1", int(os.environ.get("PORT", "8765"))
UA = {"User-Agent": "Mozilla/5.0 (personal CTI dashboard; local use)"}

RSS_SOURCES = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml"),
    ("The Record", "https://therecord.media/feed"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml"),
    ("Cisco Talos", "https://blog.talosintelligence.com/rss/"),
    ("Unit 42", "https://unit42.paloaltonetworks.com/feed/"),
    ("Wiz Research", "https://www.wiz.io/feed/rss.xml"),
    ("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# Since 21 Oct 2026 abuse.ch requires a free Auth-Key (https://auth.abuse.ch/), passed via ABUSECH_AUTH_KEY
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
# Keyless, crowd-sourced IOCs that researchers post on X, tagged by hashtag
TWEETFEED_URL = "https://api.tweetfeed.live/v1/week"
# Hashtags that describe a category rather than a malware family / campaign
TWEETFEED_CATEGORIES = set("""
phishing malware scam c2 apt infostealer stealer rat ransomware aitm cryptoscam opendir ioc iocs threatintel
cybersecurity infosec threathunting dfir botnet backdoor loader trojan spam fraud smishing cti security
""".split())

DEFAULT_PROFILE = {
    "vendors": ["Microsoft", "Cisco", "Fortinet", "Palo Alto", "Ivanti", "VMware", "Citrix", "Google", "Apple", "AWS"],
    "products": ["Exchange", "Windows", "FortiGate", "PAN-OS", "Chrome", "Kubernetes", "Active Directory", "Outlook"],
    "keywords": ["ransomware", "zero-day", "phishing", "supply chain", "data breach", "actively exploited", "infostealer"],
    "threat_actors": ["LockBit", "Lazarus", "APT29", "Scattered Spider", "Akira", "Qilin"],
    "sectors": ["finance", "banking", "healthcare", "government"],
    "min_cvss": 7.0,
    "lookback_days": 7,
    # Bulletins (news, KEV, CVEs) that mention none of these industries' terms are hidden
    # while industry_filter is on.
    "industry_filter": True,
    # Bulletins outside the chosen industries are still shown when their risk score is at least this high
    # (e.g. a critical flaw in PHP, OpenSSL or Windows hits every industry). 101 disables the exception.
    "cross_industry_min_risk": 75,
    "industries": {
        "FinTech": [
            "fintech", "financial", "finance", "bank", "banks", "banking", "banking trojan", "payment", "payments",
            "credit card", "payment card", "card skimming", "skimmer", "Magecart", "PCI DSS", "SWIFT", "wire transfer",
            "ATM", "point-of-sale", "cryptocurrency", "crypto exchange", "crypto theft", "crypto heist", "crypto wallet", "wallet", "DeFi", "blockchain",
            "trading", "brokerage", "stock exchange", "insurance", "insurer", "lending", "loan", "mortgage", "fraud", "BEC",
            "business email compromise", "PayPal", "Stripe", "Visa", "Mastercard", "open banking", "neobank",
        ],
        "ITSM": [
            "ITSM", "IT service management", "service desk", "help desk", "helpdesk", "ServiceNow", "Jira Service Management",
            "Atlassian", "Zendesk", "Freshservice", "Freshdesk", "BMC", "Remedy", "BMC Helix", "Cherwell",
            "TOPdesk", "SysAid", "ManageEngine", "ServiceDesk Plus", "Web Help Desk", "SolarWinds Service Desk", "Ivanti Neurons", "Ivanti Service Manager",
            "RMM", "remote monitoring and management", "MSP", "managed service provider", "ConnectWise", "ScreenConnect",
            "Kaseya", "N-able", "NinjaOne", "Datto", "BeyondTrust", "Remote Support", "TeamViewer", "AnyDesk",
            "Splashtop", "SimpleHelp", "Atera",
        ],
    },
}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
TAG_RE = re.compile(r"<[^>]+>")
_refresh_lock = threading.Lock()


# ---------- helpers ----------

def now_utc():
    return dt.datetime.now(dt.timezone.utc)


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def clean_text(s, limit=420):
    s = html.unescape(TAG_RE.sub(" ", s or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[:limit].rsplit(" ", 1)[0] + "…"


def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError, IndexError):
        d = None
    if d is None:
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            for fmt, n in (("%Y-%m-%dT%H:%M:%S", 19), ("%Y-%m-%d %H:%M:%S", 19), ("%Y-%m-%d", 10)):
                try:
                    d = dt.datetime.strptime(s[:n], fmt)
                    break
                except ValueError:
                    continue
    if d is None:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc).isoformat()


def local(tag):
    return tag.rsplit("}", 1)[-1].lower()


def safe_url(u):
    u = (u or "").strip()
    return u if u.startswith(("http://", "https://")) else ""


# ---------- collectors ----------

def parse_feed(source, data):
    root = ET.fromstring(data)
    items = []
    for el in root.iter():
        if local(el.tag) not in ("item", "entry"):
            continue
        f = {"title": "", "link": "", "date": "", "summary": ""}
        for c in el:
            t = local(c.tag)
            if t == "title":
                f["title"] = c.text or ""
            elif t == "link":
                f["link"] = f["link"] or c.get("href") or (c.text or "")
            elif t in ("pubdate", "published", "date", "updated") and not f["date"]:
                f["date"] = c.text or ""
            elif t in ("description", "summary") and not f["summary"]:
                f["summary"] = c.text or ""
            elif t in ("encoded", "content") and not f["summary"]:
                f["summary"] = c.text or ""
        title = clean_text(f["title"], 300)
        if not title:
            continue
        items.append({
            "type": "news",
            "source": source,
            "title": title,
            "url": safe_url(f["link"]),
            "summary": clean_text(f["summary"]),
            "published": parse_date(f["date"]),
            "cves": sorted(set(c.upper() for c in CVE_RE.findall(title + " " + f["summary"]))),
        })
    return items


def collect_rss(name, url):
    return parse_feed(name, fetch(url))


def collect_kev():
    d = json.loads(fetch(KEV_URL, 60))
    vulns = d.get("vulnerabilities", [])
    cutoff = (now_utc() - dt.timedelta(days=45)).date().isoformat()
    recent = [{
        "cve": v.get("cveID"),
        "vendor": v.get("vendorProject", ""),
        "product": v.get("product", ""),
        "name": v.get("vulnerabilityName", ""),
        "summary": clean_text(v.get("shortDescription", "")),
        "date_added": v.get("dateAdded", ""),
        "due_date": v.get("dueDate", ""),
        "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known",
    } for v in vulns if v.get("dateAdded", "") >= cutoff]
    recent.sort(key=lambda v: v["date_added"], reverse=True)
    return {"all_ids": [v.get("cveID") for v in vulns], "recent": recent, "catalog_version": d.get("catalogVersion")}


def collect_nvd(days):
    days = max(1, min(int(days), 30))
    end = now_utc()
    start = end - dt.timedelta(days=days)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    headers = dict(UA)
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    out = []
    for sev in ("CRITICAL", "HIGH"):
        q = urllib.parse.urlencode({"cvssV3Severity": sev, "pubStartDate": start.strftime(fmt),
                                    "pubEndDate": end.strftime(fmt), "resultsPerPage": 2000})
        req = urllib.request.Request(NVD_URL + "?" + q, headers=headers)
        with urllib.request.urlopen(req, timeout=60) as r:
            d = json.loads(r.read())
        for v in d.get("vulnerabilities", []):
            c = v.get("cve", {})
            desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
            score, vector = None, ""
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                m = c.get("metrics", {}).get(key)
                if m:
                    score = m[0]["cvssData"].get("baseScore")
                    vector = m[0]["cvssData"].get("vectorString", "")
                    break
            out.append({"cve": c.get("id"), "summary": clean_text(desc, 500), "cvss": score, "vector": vector,
                        "severity": sev, "published": parse_date(c.get("published")),
                        "url": "https://nvd.nist.gov/vuln/detail/" + c.get("id", "")})
        time.sleep(1 if os.environ.get("NVD_API_KEY") else 6)  # stay under the public rate limit
    return out


def collect_threatfox():
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        raise RuntimeError("needs a free abuse.ch Auth-Key: set ABUSECH_AUTH_KEY (get one at auth.abuse.ch)")
    req = urllib.request.Request(THREATFOX_API, data=json.dumps({"query": "get_iocs", "days": 2}).encode(),
                                 headers=dict(UA, **{"Auth-Key": key, "Content-Type": "application/json"}))
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.loads(r.read())
    if d.get("query_status") != "ok":
        raise RuntimeError("ThreatFox API: %s" % d.get("query_status"))
    families = {}
    for r in d.get("data") or []:
        # API rows use ioc / first_seen / tags-as-list; normalise to the export field names
        r = dict(r, ioc_value=r.get("ioc_value") or r.get("ioc"),
                 first_seen_utc=(r.get("first_seen_utc") or r.get("first_seen") or "").replace(" UTC", ""),
                 tags=",".join(r["tags"]) if isinstance(r.get("tags"), list) else (r.get("tags") or ""))
        fam = r.get("malware_printable") or r.get("malware") or "Unknown"
        f = families.setdefault(fam, {"family": fam, "alias": r.get("malware_alias") or "", "count": 0,
                                     "types": {}, "threat_types": {}, "tags": set(), "last_seen": "", "samples": []})
        f["count"] += 1
        f["types"][r.get("ioc_type", "?")] = f["types"].get(r.get("ioc_type", "?"), 0) + 1
        f["threat_types"][r.get("threat_type", "?")] = f["threat_types"].get(r.get("threat_type", "?"), 0) + 1
        for t in (r.get("tags") or "").split(","):
            if t.strip():
                f["tags"].add(t.strip())
        seen = r.get("first_seen_utc") or ""
        f["last_seen"] = max(f["last_seen"], seen)
        if len(f["samples"]) < 8:
            f["samples"].append({"ioc": r.get("ioc_value"), "type": r.get("ioc_type"), "threat": r.get("threat_type"),
                                 "confidence": r.get("confidence_level"), "seen": seen})
    fams = sorted(families.values(), key=lambda f: f["count"], reverse=True)
    for f in fams:
        f["tags"] = sorted(f["tags"])[:12]
    return {"total_iocs": sum(f["count"] for f in fams), "families": fams[:150]}


def collect_tweetfeed():
    rows = json.loads(fetch(TWEETFEED_URL, 60))
    families, categories, total = {}, {}, 0
    for r in rows:
        total += 1
        tags = [t.lstrip("#") for t in (r.get("tags") or []) if t.strip("#")]
        cats = [t for t in tags if t.lower() in TWEETFEED_CATEGORIES]
        for c in cats:
            categories[c.lower()] = categories.get(c.lower(), 0) + 1
        seen = (r.get("date") or "")[:19]
        for fam in [t for t in tags if t.lower() not in TWEETFEED_CATEGORIES]:
            f = families.setdefault(fam.lower(), {"family": fam, "alias": "", "count": 0, "types": {}, "threat_types": {},
                                                 "tags": set(), "last_seen": "", "samples": [], "source": "TweetFeed",
                                                 "reporters": set()})
            f["count"] += 1
            f["types"][r.get("type", "?")] = f["types"].get(r.get("type", "?"), 0) + 1
            f["tags"].update(cats)
            f["reporters"].add(r.get("user", ""))
            f["last_seen"] = max(f["last_seen"], seen)
            if len(f["samples"]) < 8:
                f["samples"].append({"ioc": r.get("value"), "type": r.get("type"), "threat": ", ".join(cats),
                                     "confidence": None, "seen": seen, "reporter": r.get("user", ""),
                                     "ref": safe_url(r.get("tweet"))})
    fams = sorted(families.values(), key=lambda f: f["count"], reverse=True)
    for f in fams:
        f["tags"] = sorted(f["tags"])[:12]
        f["reporters"] = len(f["reporters"] - {""})
    return {"total_iocs": total, "families": fams[:150],
            "categories": sorted(categories.items(), key=lambda kv: -kv[1])[:12]}


def collect_feodo():
    return json.loads(fetch(FEODO_URL))


def collect_all():
    profile = load_profile()
    tasks = {name: (collect_rss, (name, url)) for name, url in RSS_SOURCES}
    tasks["CISA KEV"] = (collect_kev, ())
    tasks["NVD"] = (collect_nvd, (profile.get("lookback_days", 7),))
    tasks["ThreatFox"] = (collect_threatfox, ())
    tasks["TweetFeed"] = (collect_tweetfeed, ())
    tasks["Feodo Tracker"] = (collect_feodo, ())
    results, health = {}, []
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(fn, *args): name for name, (fn, args) in tasks.items()}
        for fut in cf.as_completed(futs):
            name = futs[fut]
            try:
                results[name] = fut.result()
                n = len(results[name]) if isinstance(results[name], list) else None
                health.append({"source": name, "ok": True, "count": n})
            except Exception as e:  # one bad source must not kill the refresh
                health.append({"source": name, "ok": False, "error": str(e)[:200]})
    old = load_raw()
    now = now_utc()
    # When a source fails, reuse its previous data only if that source last succeeded < 48h ago
    times = dict(old.get("source_times") or {})
    for name in results:
        times[name] = now.isoformat()

    def fresh(name, key, empty):
        if results.get(name):
            return results[name]
        last = times.get(name)
        if last and (now - dt.datetime.fromisoformat(last)).total_seconds() < 48 * 3600 and old.get(key):
            return old[key]
        return empty

    news = []
    for name, _ in RSS_SOURCES:
        news += results.get(name) or [n for n in old.get("news", []) if n["source"] == name]
    raw = {
        "fetched_at": now.isoformat(),
        "source_times": times,
        "news": news,
        "kev": fresh("CISA KEV", "kev", {"all_ids": [], "recent": []}),
        "nvd": fresh("NVD", "nvd", []),
        "threatfox": fresh("ThreatFox", "threatfox", {"total_iocs": 0, "families": []}),
        "tweetfeed": fresh("TweetFeed", "tweetfeed", {"total_iocs": 0, "families": [], "categories": []}),
        "feodo": fresh("Feodo Tracker", "feodo", []),
        "health": sorted(health, key=lambda h: h["source"]),
    }
    tmp = RAW_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(raw, fh)
    os.replace(tmp, RAW_PATH)
    return raw


# ---------- personalization ----------

def load_profile():
    if not os.path.exists(PROFILE_PATH):
        save_profile(DEFAULT_PROFILE)
    with open(PROFILE_PATH) as fh:
        p = json.load(fh)
    return dict(DEFAULT_PROFILE, **p)


def save_profile(p):
    with open(PROFILE_PATH, "w") as fh:
        json.dump(p, fh, indent=2)


def load_raw():
    if not os.path.exists(RAW_PATH):
        return {}
    with open(RAW_PATH) as fh:
        return json.load(fh)


WEIGHTS = {"vendors": 10, "products": 12, "threat_actors": 12, "keywords": 6, "sectors": 4}


def build_matchers(profile):
    out = []
    for group, w in WEIGHTS.items():
        for term in profile.get(group, []):
            term = term.strip()
            if term:
                out.append((group, term, w, re.compile(r"(?<![\w-])" + re.escape(term) + r"(?![\w-])", re.I)))
    return out


def build_industry_matchers(profile):
    out = []
    for ind, terms in (profile.get("industries") or {}).items():
        for term in terms:
            term = term.strip()
            if term:
                out.append((ind, re.compile(r"(?<![\w-])" + re.escape(term) + r"(?![\w-])", re.I)))
    return out


def industries_for(text, ind_matchers):
    return sorted(set(ind for ind, rx in ind_matchers if rx.search(text)))


def match(text, matchers):
    hits, score = [], 0
    for group, term, w, rx in matchers:
        if rx.search(text):
            hits.append({"group": group, "term": term})
            score += w
    return hits, score


def recency(iso, lookback):
    if not iso:
        return 0.0, None
    try:
        age = (now_utc() - dt.datetime.fromisoformat(iso)).total_seconds() / 86400
    except ValueError:
        return 0.0, None
    return max(0.0, 1 - age / max(lookback, 1)), age


# Risk signals in bulletin text: (pattern, points, reason shown in the UI)
RISK_TERMS = [
    (r"actively exploited|exploited in the wild|under active exploitation|zero[- ]day|0-day", 25, "Active exploitation / zero-day"),
    (r"\bexploit(s|ed|ing)?\b", 10, "Exploitation reported"),
    (r"ransomware|extortion", 15, "Ransomware / extortion"),
    (r"remote code execution|\bRCE\b|auth(entication)? bypass|privilege escalation", 15, "Code execution / auth bypass"),
    (r"supply[- ]chain", 15, "Supply-chain attack"),
    (r"data breach|breached|stolen data|data leak|exfiltrat", 10, "Breach / data theft"),
    (r"backdoor|wiper|web ?shell|remote access trojan|\bRAT\b", 10, "Backdoor / implant"),
    (r"\bcritical\b", 8, "Described as critical"),
    (r"emergency (security )?(patch|update|fix|alert|advisory)|out-of-band|patch(es)? (now|immediately)|immediate patching", 15, "Emergency patch"),
    (r"\bunauthenticated\b|pre-auth|without authentication", 10, "Unauthenticated attack"),
    (r"widespread|mass exploitation|millions of|% of (all )?websites|internet-wide", 10, "Broad exposure"),
    (r"phishing|credential theft|account takeover|social engineering", 8, "Phishing / credential theft"),
]
LOW_SIGNAL = re.compile(r"\b(launches|funding|raises \$|acquires|acquisition|webinar|podcast|survey|report finds|announces|appoints|partners with)\b", re.I)
RISK_RX = [(re.compile(p, re.I), pts, why) for p, pts, why in RISK_TERMS]
SEVERITY_LEVELS = [(70, "critical"), (50, "high"), (30, "medium"), (0, "low")]


CVSS_IN_TEXT = re.compile(r"CVSS(?:v?[34](?:\.\d)?)?(?: base)?(?: score)?(?: of)?[:\s]*\(?(\d{1,2}\.\d)", re.I)


def text_cvss(text):
    """Highest CVSS score quoted in the text, for CVEs NVD has not scored yet."""
    vals = [float(m) for m in CVSS_IN_TEXT.findall(text) if float(m) <= 10]
    return max(vals) if vals else 0


def text_risk(text):
    pts, why = 0, []
    for rx, p, reason in RISK_RX:
        if rx.search(text):
            pts += p
            why.append(reason)
    if LOW_SIGNAL.search(text):
        pts -= 15
        why.append("Low-signal (announcement / report)")
    return pts, why


CROSS = "Cross-industry"
MAJOR_STORY_SOURCES = 5
TOPIC_STOPWORDS = set("""
the and for with from into over after amid about than that this what your their more new how why who are was were has
have had its not but via can may will use used uses using two three four five six one top week weekly recap day days says
said report reports update updates updated patch patches patched fix fixes fixed flaw flaws bug bugs vulnerability
vulnerabilities critical security attack attacks attacker attackers hackers hacker threat threats exploit exploits exploited
exploitation malware ransomware data breach breaches cyber cybersecurity users user warns warning issue issues issued
emergency released release first today now could would should against under while still just also out off all any many
most other some such them they then there these those time years year million billion news brief alert alerts advisory
active actively remote code execution rce zero-day zero day cve cves cisa adds catalog known agents agent tools tool
keys key block hit hits compromised websites website sites site government federal agencies google microsoft apple
""".split())


def topic_tokens(n):
    """Distinctive title words + CVE IDs, used to spot many outlets covering the same event."""
    toks = set(t.lower() for t in re.findall(r"[A-Za-z][A-Za-z0-9-]{2,}", n["title"])) - TOPIC_STOPWORDS
    return toks | set(n.get("cves", []))


def relevance(hits, inds):
    """0-100: industry fit (FinTech / ITSM) plus profile watchlist matches."""
    pts = 40 if inds == [CROSS] else min(50, 30 * len(inds))
    pts += min(50, sum(WEIGHTS[h["group"]] for h in hits) * 2)
    why = [("Cross-industry threat" if i == CROSS else "%s industry" % i) for i in inds] + \
        ["Watchlist: %s" % h["term"] for h in hits[:4]]
    return min(100, pts), why


def severity(risk, rel, risk_why, rel_why):
    risk = max(0, min(100, int(round(risk))))
    score = int(round(0.65 * risk + 0.35 * rel))
    level = next(name for floor, name in SEVERITY_LEVELS if score >= floor)
    return {"severity": level, "sev_score": score, "risk": risk, "relevance": rel, "why": risk_why + rel_why}


def build_view(raw, profile):
    lookback = int(profile.get("lookback_days", 7))
    min_cvss = float(profile.get("min_cvss", 7.0))
    matchers = build_matchers(profile)
    ind_matchers = build_industry_matchers(profile)
    ind_on = bool(profile.get("industry_filter")) and bool(ind_matchers)
    cross_min = float(profile.get("cross_industry_min_risk", 75))

    def industry_gate(inds, risk):
        """Industries to tag, or None to drop. High-risk items outside the industries pass as cross-industry."""
        if inds or not ind_on:
            return inds
        return [CROSS] if risk >= cross_min else None
    dropped = {"news": 0, "kev": 0, "cves": 0}
    kev_ids = set(raw.get("kev", {}).get("all_ids", []))
    cvss_by_id = dict((v["cve"], v.get("cvss")) for v in raw.get("nvd", []))
    ransomware_kev = set(v["cve"] for v in raw.get("kev", {}).get("recent", []) if v.get("ransomware"))
    today = now_utc().date().isoformat()

    # Pass 1: score each story on its own text.
    stories, seen = [], set()
    for n in raw.get("news", []):
        key = re.sub(r"\W+", "", n["title"].lower())[:80]
        if key in seen:
            continue
        seen.add(key)
        rec, age = recency(n.get("published"), lookback)
        if age is not None and age > lookback:
            continue
        text = n["title"] + " " + n["summary"]
        kev_hits = [c for c in n.get("cves", []) if c in kev_ids]
        risk, risk_why = text_risk(text)
        risk += 10
        if kev_hits:
            risk += 55
            risk_why.insert(0, "Mentions actively exploited CVE (KEV)")
        cvss = max([cvss_by_id[c] for c in n.get("cves", []) if cvss_by_id.get(c)] or [text_cvss(text)])
        if cvss:
            risk += cvss * 3
            risk_why.append("Max CVSS %.1f" % cvss)
        stories.append({"n": n, "rec": rec, "age": age, "text": text, "kev": kev_hits,
                        "risk": risk, "why": risk_why, "topics": topic_tokens(n)})

    # Pass 2: a topic many sources cover in the same 72h is one big event; every story about it
    # inherits the event's highest risk, so a terse summary isn't scored (or filtered) as minor.
    topic_sources, topic_risk = {}, {}
    for st in stories:
        if st["age"] is not None and st["age"] <= 3:
            for t in st["topics"]:
                topic_sources.setdefault(t, set()).add(st["n"]["source"])
                topic_risk[t] = max(topic_risk.get(t, 0), st["risk"])
    widely = dict((t, len(src)) for t, src in topic_sources.items()
                  if len(src) >= (3 if t.startswith("CVE-") else MAJOR_STORY_SOURCES))

    news = []
    for st in stories:
        n, risk, risk_why = st["n"], st["risk"], st["why"]
        # "php2shell" belongs to the "php" event too
        hot = [w for w in widely if any(t == w or (not w.startswith("CVE-") and t.startswith(w)) for t in st["topics"])]
        if hot:
            lead = max(hot, key=lambda t: widely[t])
            event_risk = max(topic_risk[t] for t in hot)
            if event_risk > risk:
                risk = event_risk
                risk_why.append("Same event as higher-risk coverage")
            risk += 10
            risk_why.insert(0, "Major story: %d sources covering '%s'" % (widely[lead], lead))
        inds = industry_gate(industries_for(st["text"], ind_matchers), risk)
        if inds is None:
            dropped["news"] += 1
            continue
        hits, _ = match(st["text"], matchers)
        rel, rel_why = relevance(hits, inds)
        sev = severity(risk, rel, risk_why, rel_why)
        score = sev["sev_score"] + 10 * st["rec"]
        news.append(dict(n, industries=inds, matches=hits, kev_cves=st["kev"], score=round(score, 1),
                         major_story=bool(hot), **sev))
    news.sort(key=lambda n: n.get("published") or "", reverse=True)

    cves = []
    for v in raw.get("nvd", []):
        if v.get("cvss") is not None and v["cvss"] < min_cvss:
            continue
        in_kev = v["cve"] in kev_ids
        risk_why = ["CVSS %.1f" % v["cvss"]] if v.get("cvss") else []
        risk = (v.get("cvss") or 0) * 8
        if in_kev:
            risk += 25
            risk_why.insert(0, "Actively exploited (KEV)")
        inds = industry_gate(industries_for(v["summary"], ind_matchers), risk)
        if inds is None:
            dropped["cves"] += 1
            continue
        hits, _ = match(v["summary"], matchers)
        rel, rel_why = relevance(hits, inds)
        sev = severity(risk, rel, risk_why, rel_why)
        cves.append(dict(v, industries=inds, matches=hits, in_kev=in_kev, score=sev["sev_score"], **sev))
    cves.sort(key=lambda v: v["sev_score"], reverse=True)

    kev = []
    for v in raw.get("kev", {}).get("recent", []):
        text = " ".join([v["vendor"], v["product"], v["name"], v["summary"]])
        risk, risk_why = 70, ["Actively exploited (KEV)"]
        if v.get("ransomware") or v["cve"] in ransomware_kev:
            risk += 20
            risk_why.append("Used in ransomware campaigns")
        # the deadline bonus is applied after the gate so overdue entries don't all become cross-industry
        inds = industry_gate(industries_for(text, ind_matchers), risk)
        if inds is None:
            dropped["kev"] += 1
            continue
        if v.get("due_date") and v["due_date"] <= today:
            risk += 10
            risk_why.append("CISA remediation deadline passed")
        hits, _ = match(text, matchers)
        rel, rel_why = relevance(hits, inds)
        kev.append(dict(v, industries=inds, matches=hits, **severity(risk, rel, risk_why, rel_why)))
    kev.sort(key=lambda v: (v["sev_score"], v["date_added"]), reverse=True)

    fams = []
    for src, key in (("ThreatFox", "threatfox"), ("TweetFeed", "tweetfeed")):
        for f in raw.get(key, {}).get("families", []):
            hits, _ = match(" ".join([f["family"], f.get("alias", "")] + f.get("tags", [])), matchers)
            fams.append(dict(f, source=src, matches=hits))
    fams.sort(key=lambda f: f["count"], reverse=True)

    top = sorted([n for n in news if n["matches"] or n["kev_cves"] or n["industries"]],
                 key=lambda n: n["score"], reverse=True)[:25]
    return {
        "fetched_at": raw.get("fetched_at"),
        "profile": profile,
        "top": top,
        "news": news,
        "cves": cves[:200],
        "kev": kev,
        "families": fams,
        "total_iocs": sum(raw.get(k, {}).get("total_iocs", 0) for k in ("threatfox", "tweetfeed")),
        "ioc_categories": raw.get("tweetfeed", {}).get("categories", []),
        "feodo": raw.get("feodo", [])[:50],
        "health": raw.get("health", []),
        "industry_filter": ind_on,
        "cross_industry_min_risk": cross_min,
        "filtered_out": dropped,
        "sources": [s for s, _ in RSS_SOURCES],
    }


# ---------- HTTP ----------

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=HERE, **kw)

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/data":
            return self.send_json(build_view(load_raw(), load_profile()))
        if path == "/api/profile":
            return self.send_json(load_profile())
        if path in ("/", "/index.html"):
            self.path = "/index.html"
            return super().do_GET()
        if path.lstrip("/") in APP_FILES:
            return super().do_GET()
        self.send_error(404)  # only the page and API are served, not the cache/profile files

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if self.headers.get("Origin") not in (None, "http://%s:%d" % (HOST, PORT), "http://localhost:%d" % PORT):
            return self.send_error(403)
        if path == "/api/refresh":
            if not _refresh_lock.acquire(blocking=False):
                return self.send_json({"error": "refresh already running"}, 409)
            try:
                raw = collect_all()
            finally:
                _refresh_lock.release()
            return self.send_json(build_view(raw, load_profile()))
        if path == "/api/profile":
            n = int(self.headers.get("Content-Length", 0))
            try:
                incoming = json.loads(self.rfile.read(n) or b"{}")
                p = load_profile()
                for k in ("vendors", "products", "keywords", "threat_actors", "sectors"):
                    if isinstance(incoming.get(k), list):
                        p[k] = [str(x).strip()[:80] for x in incoming[k] if str(x).strip()][:100]
                if isinstance(incoming.get("industries"), dict):
                    p["industries"] = {str(k).strip()[:40]: [str(x).strip()[:80] for x in v if str(x).strip()][:200]
                                       for k, v in incoming["industries"].items() if str(k).strip() and isinstance(v, list)}
                if "industry_filter" in incoming:
                    p["industry_filter"] = bool(incoming["industry_filter"])
                if "min_cvss" in incoming:
                    p["min_cvss"] = max(0.0, min(10.0, float(incoming["min_cvss"])))
                if "cross_industry_min_risk" in incoming:
                    p["cross_industry_min_risk"] = max(0.0, min(101.0, float(incoming["cross_industry_min_risk"])))
                if "lookback_days" in incoming:
                    p["lookback_days"] = max(1, min(30, int(incoming["lookback_days"])))
            except (ValueError, TypeError):
                return self.send_json({"error": "invalid profile"}, 400)
            save_profile(p)
            return self.send_json(build_view(load_raw(), p))
        self.send_error(404)


# Files that make up the installable app (page, manifest, offline worker, icons)
APP_FILES = ["index.html", "manifest.webmanifest", "sw.js",
             "icons/icon-192.png", "icons/icon-512.png", "icons/apple-touch-icon.png"]


def build_static(outdir):
    """Collect, score and write a static site (for GitHub Pages) into outdir."""
    raw = collect_all()
    view = build_view(raw, load_profile())
    view["static"] = True
    view["repo"] = os.environ.get("GITHUB_REPOSITORY", "")
    os.makedirs(os.path.join(outdir, "icons"), exist_ok=True)
    for f in APP_FILES:
        shutil.copyfile(os.path.join(HERE, f), os.path.join(outdir, f))
    with open(os.path.join(outdir, "data.json"), "w") as fh:
        json.dump(view, fh, separators=(",", ":"))
    open(os.path.join(outdir, ".nojekyll"), "w").close()
    return raw


def main():
    load_profile()
    if not os.path.exists(RAW_PATH):
        print("No cached data yet - collecting (about 20-40s)…")
        collect_all()
    print("Threat intel dashboard: http://%s:%d  (Ctrl+C to stop)" % (HOST, PORT))
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--collect":
        r = collect_all()
        print(json.dumps(r["health"], indent=1))
    elif len(sys.argv) > 1 and sys.argv[1] == "--build":
        r = build_static(sys.argv[2] if len(sys.argv) > 2 else "site")
        failed = [h["source"] for h in r["health"] if not h["ok"]]
        print("Built site. Failed sources: %s" % (", ".join(failed) or "none"))
    else:
        main()
