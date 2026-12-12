"""CVE intel collector: deterministic mitigation intelligence for one CVE (no LLM), stored in cve_intel.intel.

The hub passes its fetch transports in, so this module never opens a socket itself:
  fetch(url)      -> (status, parsed JSON or None); no redirects, short timeout (server.py wazuh_fetch)
  fetch_text(url) -> (status, HTML-stripped text or None); the host allowlist is already bound, and
                     server.py wazuh_fetch_text refuses every host that allow(host) rejects

collect(cve, fetch, fetch_text) queries the public CVE sources in parallel and returns the dict for the
jsonb column cve_intel.intel (sql/cve_intel.sql):
  {workarounds:[{text, source_url, publisher}], statements:[{text, source_url, publisher}],
   fix_commits:[url], kernel_paths:[...], kev:bool, kev_required_action, epss, epss_percentile,
   aliases:[...], database_specific:{...}, refs:[{url, name}], sources:[{name, status, url, fetched_at}]}
Every source fails soft on its own: a missing field or a failed request leaves that source "unavailable"
and never raises. External content is untrusted data: it is parsed, never executed or treated as
instructions. Rate-limited APIs (GitHub advisories, the CISA KEV feed) are cached in-process.
"""

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
HTTPS = re.compile(r"^https://[a-z0-9.-]+\.[a-z]{2,}(?:[/?#][^\s<>]*)?$", re.I)
COMMIT_URL = re.compile(r"^https://(?:git\.kernel\.org/|(?:www\.)?github\.com/[^/]+/[^/]+/commit/)", re.I)
KERNEL_SHA = re.compile(r"(?:[?&]id=|/commit/|/stable/[cp]/)([0-9a-f]{7,40})\b", re.I)   # stable/c/<sha> is the CVE-record form
PATCH_LINE = re.compile(r"^diff --git a/(\S+) b/\S+\s*$", re.M)
GHSA_SECTION = re.compile(r"(?im)^#{1,6}\s*(?:workarounds?|mitigations?)\s*:?\s*$")
ANY_HEADING = re.compile(r"(?m)^#{1,6}\s+\S")
DEBIAN_STATUS = re.compile(r"(?im)^\s*([a-z][a-z0-9-]{1,24})\s+"
                           r"(vulnerable|not-affected|fixed|ignored|pending|end-of-life|open|reduced)\b")

CVE_RECORD_URL = "https://cveawg.mitre.org/api/cve/"
REDHAT_URL = "https://access.redhat.com/hydra/rest/securitydata/cve/"  # leakscan: ok
UBUNTU_URL = "https://ubuntu.com/security/cves/"
GHSA_URL = "https://api.github.com/advisories?cve_id="
OSV_URL = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"  # leakscan: ok
EPSS_URL = "https://api.first.org/data/v1/epss?cve="  # leakscan: ok
DEBIAN_URL = "https://security-tracker.debian.org/tracker/"
KERNEL_PATCH_URL = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id="  # canonical, no redirect (stable/p/ answers 301)
CVE_PAGE_URL = "https://www.cve.org/CVERecord?id="

GHSA_TTL = 6 * 3600    # api.github.com without a token allows 60 requests/h: cache parsed advisories
KEV_TTL = 24 * 3600    # the full CISA KEV feed is cached for a day
_lock = threading.Lock()
_ghsa_cache = {}       # cve -> (monotonic, advisories list)
_kev = {"at": 0.0, "by_cve": {}}   # cveID -> feed row


def _clip(value, limit):
    return " ".join(str(value or "").split())[:limit]


def _english(rows, count, limit):
    """CVE-record text fields keep only English entries, whitespace-clipped, capped."""
    return [_clip(row.get("value"), limit) for row in (rows if isinstance(rows, list) else [])
            if isinstance(row, dict) and re.match(r"^en\b", str(row.get("lang") or ""), re.I)][:count]


def _https(value):
    return isinstance(value, str) and len(value) <= 600 and bool(HTTPS.match(value))


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _status_of(status):
    return f"HTTP {status}" if isinstance(status, int) and status >= 300 else "unavailable"


def parse_cve_record(cve, body):
    """The cveawg.mitre.org record: CNA and ADP workarounds/solutions and references. None when the record
    is missing or not PUBLISHED for this id. (Moved from cve_research() in wazuh_native.py.)"""
    if not isinstance(body, dict):
        return None
    meta = body.get("cveMetadata")
    if not isinstance(meta, dict) or meta.get("cveId") != cve or meta.get("state") != "PUBLISHED":
        return None
    containers = body.get("containers") or {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    adp_raw = containers.get("adp")
    adp = [rec for rec in adp_raw[:4] if isinstance(rec, dict)] if isinstance(adp_raw, list) else []
    refs = (cna.get("references") or [])[:40] if isinstance(cna.get("references"), list) else []
    for rec in adp:
        refs += (rec.get("references") or [])[:10] if isinstance(rec.get("references"), list) else []
    tags = lambda ref: ref.get("tags") if isinstance(ref, dict) and isinstance(ref.get("tags"), list) else []
    refs = [ref for ref in refs if isinstance(ref, dict) and _https(ref.get("url"))
            and not any(re.search(r"exploit|poc", str(t), re.I) for t in tags(ref))]
    refs.sort(key=lambda ref: -int(any(re.search(r"advisory|mitigation|patch", str(t), re.I) for t in tags(ref))))
    provider = cna.get("providerMetadata") if isinstance(cna.get("providerMetadata"), dict) else {}
    return {
        "cna": _clip(provider.get("shortName"), 80),
        "title": _clip(cna.get("title"), 240),
        "description": _english(cna.get("descriptions"), 1, 850),
        "workarounds": _english(cna.get("workarounds"), 3, 850),
        "solutions": _english(cna.get("solutions"), 2, 650),
        "adp": [{"publisher": _clip((rec.get("providerMetadata") or {}).get("shortName"), 80)
                 if isinstance(rec.get("providerMetadata"), dict) else "",
                 "workarounds": _english(rec.get("workarounds"), 2, 550),
                 "solutions": _english(rec.get("solutions"), 1, 550)} for rec in adp],
        "references": [{"url": ref["url"], "name": _clip(ref.get("name"), 120)} for ref in refs[:12]],
        "all_ref_urls": [ref["url"] for ref in refs],
    }


def _fix_commits(urls):
    """Upstream fix commit URLs (git.kernel.org, github.com/.../commit/) among the references."""
    return [u for u in urls if _https(u) and COMMIT_URL.match(u)][:12]


def _kernel_shas(urls):
    """Commit ids linked from git.kernel.org / github commit URLs, newest first, max 4."""
    shas = []
    for url in urls:
        if not _https(url):
            continue
        m = KERNEL_SHA.search(url) if "git.kernel.org" in url else (
            re.search(r"/commit/([0-9a-f]{7,40})\b", url, re.I) if "/commit/" in url else None)
        if m and m.group(1).lower() not in shas:
            shas.append(m.group(1).lower())
    return shas[:4]


def parse_ghsa_workarounds(description):
    """The 'Workarounds' / 'Mitigation' / 'Mitigations' markdown sections of a GHSA description."""
    if not isinstance(description, str):
        return []
    out = []
    for body in GHSA_SECTION.split(description)[1:]:
        text = _clip(ANY_HEADING.split(body)[0], 1200)
        if text:
            out.append(text)
        if len(out) == 3:
            break
    return out


def parse_debian(cve, text):
    """Debian security tracker page (already stripped to text): the Notes block and per-release status."""
    out = {"statements": []}
    if not isinstance(text, str) or not text.strip():
        return out
    url = DEBIAN_URL + cve
    source = {"source_url": url, "publisher": "Debian Security Tracker"}
    if "Notes:" in text:
        notes = _clip(DEBIAN_STATUS.split(text.split("Notes:", 1)[1])[0], 1200)
        if notes:
            out["statements"].append({"text": notes, **source})
    releases = {}
    for m in DEBIAN_STATUS.finditer(text):
        releases.setdefault(m.group(1), m.group(2))
    for release, status in list(releases.items())[:20]:
        out["statements"].append({"text": f"{release}: {status}", **source})
    return out


def _source_cve_record(cve, fetch):
    url = CVE_RECORD_URL + cve
    status, body = fetch(url)
    record = parse_cve_record(cve, body) if status == 200 else None
    if record is None:
        return ("no published record for this ID" if status == 200 else _status_of(status)), {}
    page = CVE_PAGE_URL + cve
    out = {"refs": record["references"], "fix_commits": _fix_commits(record["all_ref_urls"]),
           "workarounds": [], "statements": []}
    for text in record["workarounds"]:
        out["workarounds"].append({"text": text, "source_url": page, "publisher": record["cna"] or "CNA"})
    for text in record["solutions"]:
        out["statements"].append({"text": text, "source_url": page, "publisher": record["cna"] or "CNA"})
    for adp in record["adp"]:
        for text in adp["workarounds"]:
            out["workarounds"].append({"text": text, "source_url": page, "publisher": adp["publisher"] or "ADP"})
        for text in adp["solutions"]:
            out["statements"].append({"text": text, "source_url": page, "publisher": adp["publisher"] or "ADP"})
    out["_kernel"] = {"cna": record["cna"], "shas": _kernel_shas(record["all_ref_urls"])}
    return "published", out


def _source_redhat(cve, fetch):
    url = REDHAT_URL + cve + ".json"
    status, body = fetch(url)
    if status != 200 or not isinstance(body, dict):
        return _status_of(status), {}
    out = {"workarounds": [], "statements": []}
    source = {"source_url": url, "publisher": "Red Hat"}
    mitigation = body.get("mitigation")
    value = _clip(mitigation.get("value"), 1200) if isinstance(mitigation, dict) else _clip(mitigation, 1200)
    if value:
        out["workarounds"].append({"text": value, **source})
    statement = _clip(body.get("statement"), 1200)
    if statement:
        out["statements"].append({"text": statement, **source})
    for row in (body.get("affected_release") or [])[:12]:
        if isinstance(row, dict):
            text = _clip(" ".join(str(row.get(k) or "") for k in ("product", "release", "package")), 200)
            if text:
                out["statements"].append({"text": "affected_release: " + text, **source})
    for row in (body.get("package_state") or [])[:12]:
        if isinstance(row, dict):
            text = _clip(" ".join(str(row.get(k) or "") for k in ("product_name", "package_name", "fix_state", "cpe")), 200)
            if text:
                out["statements"].append({"text": "package_state: " + text, **source})
    if not out["workarounds"] and not out["statements"]:
        return "unavailable", out
    return "ok", out


def _source_ubuntu(cve, fetch):
    url = UBUNTU_URL + cve + ".json"
    status, body = fetch(url)
    if status != 200 or not isinstance(body, dict):
        return _status_of(status), {}
    out = {"workarounds": [], "statements": []}
    source = {"source_url": url, "publisher": "Ubuntu"}
    mitigation = body.get("mitigation")
    value = _clip(mitigation.get("value") if isinstance(mitigation, dict) else mitigation, 1200)
    if value:
        out["workarounds"].append({"text": value, **source})
    description = _clip(body.get("ubuntu_description") or body.get("description"), 1200)
    if description:
        out["statements"].append({"text": description, **source})
    for note in (body.get("notes") or [])[:8]:
        text = _clip(note.get("note") if isinstance(note, dict) else note, 600)
        if text:
            out["statements"].append({"text": text, **source})
    releases = body.get("releases") if isinstance(body.get("releases"), dict) else body.get("statuses")
    if isinstance(releases, dict):
        for name, row in list(releases.items())[:20]:
            state = row.get("status") if isinstance(row, dict) else row
            if isinstance(state, str) and state:
                out["statements"].append({"text": f"{name}: {state}", **source})
    if not out["workarounds"] and not out["statements"]:
        return "unavailable", out
    return "ok", out


def _ghsa_advisories(cve, fetch):
    """api.github.com/advisories without a token: 60 requests/h, so parsed results are cached."""
    with _lock:
        hit = _ghsa_cache.get(cve)
        if hit and time.monotonic() - hit[0] < GHSA_TTL:
            return 200, hit[1]
    status, body = fetch(GHSA_URL + cve)
    advisories = [a for a in body if isinstance(a, dict)][:8] if status == 200 and isinstance(body, list) else None
    if advisories is not None:
        with _lock:
            _ghsa_cache[cve] = (time.monotonic(), advisories)
    return status, advisories


def _source_ghsa(cve, fetch):
    url = GHSA_URL + cve
    status, advisories = _ghsa_advisories(cve, fetch)
    if not advisories:
        return _status_of(status) if advisories is None else "no advisories", {}
    out = {"workarounds": [], "fix_commits": []}
    refs = []
    for advisory in advisories:
        page = advisory.get("html_url") if _https(advisory.get("html_url")) else url
        publisher = "GitHub Advisory " + _clip(advisory.get("ghsa_id"), 20)
        for text in parse_ghsa_workarounds(advisory.get("description")):
            out["workarounds"].append({"text": text, "source_url": page, "publisher": publisher})
        refs += [r.get("url") for r in advisory.get("references") or [] if isinstance(r, dict)]
    out["fix_commits"] = _fix_commits(refs)
    return "ok", out


def _source_osv(cve, fetch):
    url = OSV_URL + cve
    status, body = fetch(url)
    if status != 200 or not isinstance(body, dict):
        return _status_of(status), {}
    out = {"aliases": [a for a in body.get("aliases") or [] if isinstance(a, str)][:12]}
    specific = body.get("database_specific")
    if isinstance(specific, dict):
        out["database_specific"] = specific
    refs = [{"url": r["url"], "name": _clip(r.get("type"), 60)}
            for r in body.get("references") or [] if isinstance(r, dict) and _https(r.get("url"))][:12]
    if refs:
        out["refs"] = refs
    if not out["aliases"] and "database_specific" not in out and not refs:
        return "unavailable", out
    return "ok", out


def _kev_entry(cve, fetch):
    """The CISA KEV feed, cached whole for 24 h. Returns (feed_ok, row or None)."""
    with _lock:
        if time.monotonic() - _kev["at"] < KEV_TTL and _kev["by_cve"]:
            return True, _kev["by_cve"].get(cve)
    status, body = fetch(KEV_URL)
    if status == 200 and isinstance(body, dict) and isinstance(body.get("vulnerabilities"), list):
        entries = {row["cveID"].upper(): row for row in body["vulnerabilities"]
                   if isinstance(row, dict) and isinstance(row.get("cveID"), str)}
        with _lock:
            _kev["at"] = time.monotonic()
            _kev["by_cve"] = entries
        return True, entries.get(cve)
    return False, None


def _source_kev(cve, fetch):
    feed_ok, row = _kev_entry(cve, fetch)
    if not feed_ok:
        return "unavailable", {}
    out = {"kev": row is not None}
    if row:
        out["kev_required_action"] = _clip(row.get("requiredAction"), 400)
    return "ok", out


def _source_epss(cve, fetch):
    """EPSS score and percentile: prioritisation only, never a verdict."""
    url = EPSS_URL + cve
    status, body = fetch(url)
    if status != 200 or not isinstance(body, dict):
        return _status_of(status), {}
    data = body.get("data")
    row = data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else None
    if not row or row.get("cve") != cve:
        return "unavailable", {}
    try:
        return "ok", {"epss": float(row.get("epss")), "epss_percentile": float(row.get("percentile"))}
    except (TypeError, ValueError):
        return "unavailable", {}


def _source_debian(cve, fetch_text):
    url = DEBIAN_URL + cve
    status, text = fetch_text(url)
    if status != 200 or not isinstance(text, str) or not text.strip():
        return _status_of(status), {}
    out = parse_debian(cve, text)
    if not out["statements"]:
        return "unavailable", out
    return "ok", out


def _source_kernel(shas, fetch_text):
    """Kernel CVEs (CNA "Linux"): the fix commit's patch, reduced to the touched file paths."""
    url = KERNEL_PATCH_URL + shas[0]
    status, text = fetch_text(url)
    if status != 200 or not isinstance(text, str):
        return _status_of(status), {}
    paths = []
    for m in PATCH_LINE.finditer(text):
        if m.group(1) not in paths:
            paths.append(m.group(1))
    if not paths:
        return "unavailable", {}
    return "ok", {"kernel_paths": paths[:200]}


def _merge(intel, part):
    for key in ("workarounds", "statements", "fix_commits", "kernel_paths", "refs"):
        values = part.get(key)
        if isinstance(values, list):
            intel[key].extend(v for v in values if isinstance(v, (str, dict)))
    for key in ("kev", "kev_required_action", "epss", "epss_percentile", "aliases", "database_specific"):
        if part.get(key) is not None:
            intel[key] = part[key]


def _run(task):
    """One source: fail soft, never raise; returns (name, url, status, part, fetched_at)."""
    name, url, fn = task
    at = _now()
    try:
        status, part = fn()
    except Exception:
        status, part = "error", {}
    return name, url, status if isinstance(status, str) else "error", part if isinstance(part, dict) else {}, at


def collect(cve, fetch, fetch_text):
    """Collect the intel dict for one CVE from all sources, in parallel. Each source records itself in
    sources and fails soft on its own. fetch_text is the hub's wazuh_fetch_text with the allowlist bound."""
    cve = str(cve or "").strip().upper()
    if not CVE_ID.match(cve):
        raise ValueError("not a CVE id: " + repr(cve))
    intel = {"workarounds": [], "statements": [], "fix_commits": [], "kernel_paths": [],
             "kev": False, "epss": None, "refs": [], "sources": []}
    tasks = [
        ("cve_record", CVE_RECORD_URL + cve, lambda: _source_cve_record(cve, fetch)),
        ("redhat", REDHAT_URL + cve + ".json", lambda: _source_redhat(cve, fetch)),
        ("ubuntu", UBUNTU_URL + cve + ".json", lambda: _source_ubuntu(cve, fetch)),
        ("ghsa", GHSA_URL + cve, lambda: _source_ghsa(cve, fetch)),
        ("osv", OSV_URL + cve, lambda: _source_osv(cve, fetch)),
        ("kev", KEV_URL, lambda: _source_kev(cve, fetch)),
        ("epss", EPSS_URL + cve, lambda: _source_epss(cve, fetch)),
        ("debian", DEBIAN_URL + cve, lambda: _source_debian(cve, fetch_text)),
    ]
    with ThreadPoolExecutor(max_workers=min(6, len(tasks))) as pool:
        results = list(pool.map(_run, tasks))
    kernel = None
    for name, url, status, part, at in results:
        intel["sources"].append({"name": name, "status": status, "url": url, "fetched_at": at})
        _merge(intel, part)
        if name == "cve_record":
            kernel = part.get("_kernel")
    if kernel and str(kernel.get("cna") or "").lower() == "linux" and kernel.get("shas"):
        with ThreadPoolExecutor(max_workers=1) as pool:
            name, url, status, part, at = list(pool.map(_run, [
                ("kernel_patch", KERNEL_PATCH_URL + kernel["shas"][0],
                 lambda: _source_kernel(kernel["shas"], fetch_text))]))[0]
        intel["sources"].append({"name": name, "status": status, "url": url, "fetched_at": at})
        _merge(intel, part)
    seen = set()
    for key in ("workarounds", "statements"):
        kept = []
        for entry in intel[key]:
            text = entry.get("text") if isinstance(entry, dict) else entry
            if text and text not in seen:
                seen.add(text)
                kept.append(entry)
        intel[key] = kept[:24]
    intel["fix_commits"] = list(dict.fromkeys(u for u in intel["fix_commits"] if isinstance(u, str)))[:12]
    intel["refs"] = intel["refs"][:24]
    return intel
