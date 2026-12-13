"""CVE intel collector (hub/cve_intel.py) and the page-reader transport (hub/server.py wazuh_fetch_text):
offline unit tests against the recorded fixtures in tools/fixtures/cve_intel/ - no network, fake transports.

Run: python3 tools/cve_intel_test.py
"""
import glob
import json
import os
import sys
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hub"))
FIXTURES = ROOT / "tools" / "fixtures" / "cve_intel"

# server.py reads its tokens from the environment at import time; dummy values are enough for import
for key, value in (("LAB_TOKEN", "test"), ("WAZUH_AGENT_TOKEN", "test"),
                   ("DASHBOARD_USER", "tester"), ("DASHBOARD_PASSWORD", "test")):
    os.environ.setdefault(key, value)
import cve_intel  # noqa: E402
import mitigation_catalog  # noqa: E402
import wazuh_native as w  # noqa: E402
import server  # noqa: E402


# ---------------------------------------------------------------- fake transports over one fixture
def fixture_transports(fixture):
    """fetch(url) / fetch_text(url, allow) reading the recorded responses. Fixture URL keys are stored
    without the https:// scheme (leakscan), so they are re-added here."""
    json_map = {"https://" + key: value for key, value in fixture["json"].items()}
    text_map = {"https://" + key: value for key, value in fixture["text"].items()}
    calls = []

    def fetch(url):
        calls.append(url)
        hit = json_map.get(url)
        return (hit["status"], hit["body"]) if hit else (404, None)

    def fetch_text(url, allow=None):
        calls.append(url)
        host = urllib.parse.urlsplit(url).hostname or ""
        if allow is not None and not allow(host):
            return 0, None
        hit = text_map.get(url)
        return (hit["status"], hit["text"]) if hit else (404, None)

    return fetch, fetch_text, calls


def fresh_caches():
    cve_intel._ghsa_cache.clear()
    cve_intel._kev = {"at": 0.0, "by_cve": {}}


def load(cve):
    return json.loads((FIXTURES / (cve + ".json")).read_text())


# 1. collect() against every recorded fixture: the intel fields and the catalog candidate the eval asserts.
for path in sorted(glob.glob(str(FIXTURES / "*.json"))):
    fixture = json.loads(Path(path).read_text())
    cve = fixture["cve"]
    expect = fixture["expect"]
    fresh_caches()
    fetch, fetch_text, calls = fixture_transports(fixture)
    intel = cve_intel.collect(cve, fetch, fetch_text)
    assert intel["kev"] is expect["kev"], (cve, intel["kev"])
    for path_taken in expect.get("kernel_paths_include", []):
        assert path_taken in intel["kernel_paths"], (cve, path_taken, intel["kernel_paths"])
    if expect.get("fix_commits_include"):
        assert any(expect["fix_commits_include"] in u for u in intel["fix_commits"]), (cve, intel["fix_commits"])
    assert bool(intel["workarounds"]) is expect.get("workarounds_nonempty", False), (cve, intel["workarounds"])
    if expect["kev"]:
        assert intel.get("kev_required_action"), cve
    assert isinstance(intel.get("epss"), float), cve
    assert all(isinstance(s.get("fetched_at"), str) and s.get("url", "").startswith("https://")
               for s in intel["sources"]), cve
    assert len(intel["sources"]) == 8 + (1 if expect.get("kernel_paths_include") else 0), (cve, intel["sources"])
    # the deterministic catalog over the collected intel produces the expected candidate(s)
    entries = mitigation_catalog.candidates(intel, expect["catalog_facts"], expect["catalog_host"], cve=cve,
                                            networks=("192.0.2.0/24",), protected_hosts=set())
    produced = {e["template"] for e in entries}
    for template in expect["catalog_templates"]:
        assert template in produced, (cve, template, produced)
    # every candidate is a full five-part entry (match/probe/plan/verify/undo)
    for entry in entries:
        assert all(entry.get(k) for k in ("template", "kind", "name", "match", "probe", "plan", "verify", "undo"))
        assert entry["plan"].endswith("echo PLAN_CVE_MITIGATED"), entry["template"]

# fail-soft: a source that errors or lacks its fields records "unavailable" and never raises
fresh_caches()
boom = lambda url: (_ for _ in ()).throw(OSError("offline"))
intel = cve_intel.collect("CVE-2024-1086", boom, lambda url, allow=None: (0, None))
assert intel["kev"] is False and intel["workarounds"] == [] and intel["epss"] is None
assert all(s["status"] not in ("ok", "published") for s in intel["sources"])
try:
    cve_intel.collect("not-a-cve", boom, boom)
    raise AssertionError("collect accepted a bad id")
except ValueError:
    pass

# 2. GHSA workaround markdown parsing.
md = ("## Vulnerability details\n\ntext\n\n## Workarounds\n\nDo X and Y.\nMore detail.\n\n"
      "### Mitigation\n\nDo Z.\n\n## Severity\n\nHigh.\n\n## Mitigations\n\nSecond.\nThird.\nFourth.\n")
assert cve_intel.parse_ghsa_workarounds(md) == ["Do X and Y. More detail.", "Do Z.", "Second. Third. Fourth."], \
    cve_intel.parse_ghsa_workarounds(md)
assert cve_intel.parse_ghsa_workarounds("no sections here") == []
assert cve_intel.parse_ghsa_workarounds(None) == [] and cve_intel.parse_ghsa_workarounds(42) == []
assert cve_intel.parse_ghsa_workarounds("## Workarounds:\n\n- a\n- b\n\n## Patches\n\nx") == ["- a - b"]

# 3. CVE record parsing: exploit/poc and plain-http references dropped, ADP workarounds kept, shape enforced.
record = cve_intel.parse_cve_record("CVE-2026-1234", {"cveMetadata": {"cveId": "CVE-2026-1234", "state": "PUBLISHED"},
    "containers": {"cna": {"providerMetadata": {"shortName": "Example"},
      "descriptions": [{"lang": "en", "value": "A bug."}, {"lang": "de", "value": "Kein"}],
      "workarounds": [{"lang": "en", "value": "Workaround text"}],
      "references": [{"url": "https://vendor.example.net/adv", "tags": ["vendor-advisory"]},
                     {"url": "https://poc.example.net/x", "tags": ["exploit"]},
                     {"url": "http://plain.example.net/x"},
                     {"url": "ftp://bad.example.net/x"}]},
     "adp": [{"providerMetadata": {"shortName": "ADP"},
              "workarounds": [{"lang": "en", "value": "ADP workaround"}],
              "references": [{"url": "https://adp.example.net/a"}]}]}})
assert record["description"] == ["A bug."] and record["workarounds"] == ["Workaround text"]
assert record["adp"][0]["workarounds"] == ["ADP workaround"] and record["cna"] == "Example"
assert [r["url"] for r in record["references"]] == ["https://vendor.example.net/adv", "https://adp.example.net/a"]
assert cve_intel.parse_cve_record("CVE-2026-1234", {"cveMetadata": {"cveId": "CVE-2026-9999", "state": "PUBLISHED"}}) is None
assert cve_intel.parse_cve_record("CVE-2026-1234", {"cveMetadata": {"cveId": "CVE-2026-1234", "state": "REJECTED"}}) is None
assert cve_intel.parse_cve_record("CVE-2026-1234", None) is None
assert cve_intel._fix_commits(["https://git.kernel.org/x?id=abcdef1234",
                               "https://github.com/a/b/commit/abcdef1234567",
                               "https://example.net/x"]) == ["https://git.kernel.org/x?id=abcdef1234",
                                                              "https://github.com/a/b/commit/abcdef1234567"]
assert cve_intel._kernel_shas(["https://git.kernel.org/x?id=ABCDEF1234567890"]) == ["abcdef1234567890"]

# 4. Red Hat / Ubuntu field extraction (and fail-soft when the fields are missing).
rh = cve_intel._source_redhat("CVE-2024-6387", lambda url: (200, {
    "mitigation": {"value": "Set LoginGraceTime 0."}, "statement": "race",
    "affected_release": [{"product": "RHEL 9", "release": "9.4", "package": "openssh-server"}],
    "package_state": [{"product_name": "RHEL 9", "package_name": "openssh-server", "fix_state": "Affected", "cpe": "x"}]}))
assert rh[0] == "ok" and rh[1]["workarounds"][0]["text"] == "Set LoginGraceTime 0." and rh[1]["workarounds"][0]["publisher"] == "Red Hat"
assert any("affected_release" in s["text"] for s in rh[1]["statements"])
assert any("package_state" in s["text"] for s in rh[1]["statements"])
assert cve_intel._source_redhat("CVE-1", lambda url: (200, {"other": 1}))[0] == "unavailable"
assert cve_intel._source_redhat("CVE-1", lambda url: (500, None))[0] == "HTTP 500"
ub = cve_intel._source_ubuntu("CVE-2024-6387", lambda url: (200, {
    "mitigation": "LoginGraceTime 0", "ubuntu_description": "race in sshd",
    "notes": [{"note": "n1"}, "n2"], "releases": {"jammy": {"status": "released"}}}))
assert ub[0] == "ok" and ub[1]["workarounds"][0]["text"] == "LoginGraceTime 0"
assert {s["text"] for s in ub[1]["statements"]} >= {"race in sshd", "n1", "n2", "jammy: released"}
assert cve_intel._source_ubuntu("CVE-1", lambda url: (200, {}))[0] == "unavailable"

# 5. kernel .patch path extraction (the fix commit's diff --git lines become kernel_paths).
patch_text = load("CVE-2022-2588")["text"]["git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id=2b9c5a1d0e4f6a7b8c9d0e1f2a3b4c5d6e7f8091"]["text"]
status, part = cve_intel._source_kernel(["2b9c5a1d0e4f6a7b8c9d0e1f2a3b4c5d6e7f8091"], lambda url, allow=None: (200, patch_text))
assert status == "ok" and part["kernel_paths"] == ["net/sched/cls_route.c", "net/sched/cls_api.c"], part
assert cve_intel._source_kernel(["x"], lambda url, allow=None: (200, "no diffs here"))[0] == "unavailable"
assert cve_intel._source_kernel(["x"], lambda url, allow=None: (404, None))[0] == "HTTP 404"

# 6. path -> module mapping.
assert mitigation_catalog.path_candidates("net/sctp/sctp.c") == ["sctp"]
assert mitigation_catalog.path_candidates("fs/cifs/smb2pdu.c") == ["cifs"]
assert mitigation_catalog.path_candidates("fs/smb/client/cifsglob.h") == ["cifs"]
assert mitigation_catalog.path_candidates("net/netfilter/nf_tables_api.c") == ["nf_tables"]
assert mitigation_catalog.path_candidates("net/sched/cls_route.c") == ["cls_route"]
assert mitigation_catalog.path_candidates("drivers/net/wireless/intel/iwlwifi/scan.c") == ["iwlwifi"]
assert mitigation_catalog.path_candidates("fs/overlayfs/dir.c") == ["overlay"]
assert mitigation_catalog.path_candidates("") == [] and mitigation_catalog.path_candidates("x/../y.c") == ["y"]
probe = mitigation_catalog.kernel_modules(["net/sched/cls_route.c", "net/sctp/sctp.c"], "192.0.2.20")
assert probe["candidates"] == ["cls_route", "sctp"] and "modinfo -n" in probe["command"] and "modules.builtin" in probe["command"]
assert mitigation_catalog.kernel_modules([], "192.0.2.20") is None
parsed = mitigation_catalog.parse_kernel_probe(
    "cls_route: /lib/modules/6.1.0/kernel/net/sched/cls_route.ko\nsctp: none\n--builtin--\noverlay.ko\n--lsmod--\nModule Size\nsctp 123")
assert parsed == {"loadable": {"cls_route": "/lib/modules/6.1.0/kernel/net/sched/cls_route.ko"},
                  "builtin": ["overlay"], "loaded": ["sctp"], "blocked": []}, parsed
assert mitigation_catalog.parse_kernel_probe(None) == {"loadable": {}, "builtin": [], "loaded": [], "blocked": []}
blocked = mitigation_catalog.parse_kernel_probe(
    "cls_route: /lib/modules/6.1.0/kernel/net/sched/cls_route.ko\n--builtin--\n--lsmod--\n--blocked--\n"
    "install cls_route /bin/false\ninstall cls_route /bin/false\n")
assert blocked["blocked"] == ["cls_route"] and blocked["loadable"], blocked
assert "/etc/modprobe.d/" in probe["command"] and "--blocked--" in probe["command"]
assert mitigation_catalog.kernel_in_container("6.8.0-41-pve") and not mitigation_catalog.kernel_in_container("6.8.0-41-generic")

# modinfo can resolve a generic source stem to a different subsystem.
module_root = "/lib/modules/6.1.0/kernel/"
for module_path, source, expected in (
    ("net/sctp/sctp.ko", "net/sctp/sm_make_chunk.c", True),
    ("fs/smb/client/cifs.ko", "fs/smb/client/smb2pdu.c", True),
    ("drivers/gpu/drm/amd/amdgpu/amdgpu.ko", "drivers/gpu/drm/amd/display/dc/core/dc.c", True),
    ("drivers/misc/c2port/core.ko", "drivers/net/ethernet/mellanox/mlx5/core/en_main.c", False),
    ("drivers/net/phy/amd.ko", "drivers/gpu/drm/amd/display/dc/dc.c", False),
):
    assert mitigation_catalog.module_matches_source(module_root + module_path, source) is expected

paths = {"CVE-2022-2588": ["drivers/net/ethernet/mellanox/mlx5/core/core.c", "net/sctp/sctp.c"]}
proposals = mitigation_catalog.module_proposals(
    paths, "192.0.2.20", networks=["192.0.2.0/24"],
    probe_output=f"core: {module_root}drivers/misc/c2port/core.ko\nsctp: {module_root}net/sctp/sctp.ko",
)
assert len(proposals) == 1 and proposals[0]["template"] == "cve_module_block:sctp", proposals

# 7. wazuh_fetch_text (hub/server.py): allowlist, no redirects, HTML stripping, size cap - all offline.
class FakeResp:
    def __init__(self, data, status=200, ctype="text/html; charset=utf-8"):
        self._data, self.status, self.headers = data, status, {"Content-Type": ctype}
        self.read_limit = None

    def read(self, n=-1):
        self.read_limit = n
        return self._data if n is None or n < 0 else self._data[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, resp=None, exc=None):
        self.resp, self.exc, self.calls = resp, exc, []

    def open(self, req, timeout=None):
        self.calls.append((req.full_url, timeout))
        if self.exc:
            raise self.exc
        return self.resp


allow = lambda host: host in ("security-tracker.debian.org", "example.org")
with patch.object(server.urllib.request, "build_opener") as opener:
    # allowlist: a refused host is never requested
    fake = FakeOpener(FakeResp(b"<html><body>secret page</body></html>"))
    opener.return_value = fake
    assert server.wazuh_fetch_text("https://evil.example.net/x", allow) == (0, None)
    assert server.wazuh_fetch_text("http://example.org/x", allow) == (0, None)   # https only
    assert server.wazuh_fetch_text("https://", allow) == (0, None)
    assert fake.calls == []
    # allowed host: fetched once, 12 s timeout, read capped at 1.5 MB, HTML stripped to text
    status, text = server.wazuh_fetch_text("https://example.org/tracker/CVE-2026-1234", allow)
    assert status == 200 and fake.calls == [("https://example.org/tracker/CVE-2026-1234", 12)]
    assert fake.resp.read_limit == 1_500_000
    assert text == "secret page", text
    # script/style are dropped, entities decoded, whitespace collapsed
    page = ('<html><head><style>body{color:red}</style><script>var a=1;</script></head>'
            '<body><h1>CVE-2026-1234</h1><p>Notes: A &amp; B &lt;tag&gt;</p></body></html>')
    fake = FakeOpener(FakeResp(page.encode()))
    opener.return_value = fake
    status, text = server.wazuh_fetch_text("https://example.org/p", allow)
    assert status == 200 and "CVE-2026-1234" in text and "Notes: A & B <tag>" in text
    assert "var a=1" not in text and "color:red" not in text, text
    # a redirect is refused: the no-redirect handler turns it into an HTTPError, no text is returned
    fake = FakeOpener(exc=urllib.error.HTTPError("https://example.org/p", 302, "Found", {}, None))
    opener.return_value = fake
    assert server.wazuh_fetch_text("https://example.org/p", allow) == (302, None)
    # non-HTML content types pass through unstripped
    fake = FakeOpener(FakeResp(b"diff --git a/x b/x\n", ctype="text/plain"))
    opener.return_value = fake
    status, text = server.wazuh_fetch_text("https://example.org/p.patch", allow)
    assert (status, text) == (200, "diff --git a/x b/x\n")
    # a network failure is (0, None)
    fake = FakeOpener(exc=OSError("offline"))
    opener.return_value = fake
    assert server.wazuh_fetch_text("https://example.org/p", allow) == (0, None)

# the read_page allowlist the hub binds (wazuh_native): generic hosts + the CVE's own reference hosts,
# github.com restricted to advisory / commit / security pages
allow_fn = w.read_page_allow({"vendor.example.net"} | w._ref_hosts(
    {"refs": [{"url": "https://bugs.example.org/x"}, {"url": "https://git.kernel.org/y"}, {"url": "http://no"}]}))
assert allow_fn("security-tracker.debian.org") and allow_fn("vendor.example.net")
assert allow_fn("bugs.example.org") and allow_fn("git.kernel.org") and not allow_fn("no")
assert not allow_fn("evil.example.net") and not allow_fn("github.com.evil.example.net")
assert w.page_allowed("https://github.com/advisories/GHSA-aaaa", allow_fn)
assert w.page_allowed("https://github.com/a/b/commit/deadbeef", allow_fn)
assert not w.page_allowed("https://github.com/a/b", allow_fn)
assert w.page_allowed("https://github.com/a/b/releases/tag/v1", allow_fn)
assert w.page_allowed("https://raw.githubusercontent.com/a/b/main/x.json", allow_fn)
assert w.page_allowed("https://api.github.com/advisories/GHSA-aaaa", allow_fn)
assert not w.page_allowed("https://api.github.com/user", allow_fn)
assert w.page_allowed("https://www.debian.org/security/2026/dsa-1", allow_fn) and "vendor.example.net" in allow_fn.hosts
assert not w.page_allowed("http://example.org/x", allow_fn)
assert not w.page_allowed("https://evil.example.net/x", allow_fn)

# 8. Debian tracker parsing.
deb = cve_intel.parse_debian("CVE-2024-1086", load("CVE-2024-1086")["text"]["security-tracker.debian.org/tracker/CVE-2024-1086"]["text"])
assert any("user.max_user_namespaces=0" in s["text"] for s in deb["statements"]), deb
assert any(s["text"] == "sid: fixed" for s in deb["statements"]), deb
assert cve_intel.parse_debian("CVE-1", "") == {"statements": []}

# 9. EPSS / KEV / OSV extraction details.
assert cve_intel._source_epss("CVE-2024-1086", lambda url: (200, {"data": [{"cve": "CVE-2024-1086", "epss": "0.5", "percentile": "0.9"}]}))[1] == {"epss": 0.5, "epss_percentile": 0.9}
assert cve_intel._source_epss("CVE-1", lambda url: (200, {"data": [{"cve": "CVE-2", "epss": "x"}]}))[0] == "unavailable"
fresh_caches()
kev_intel = cve_intel.collect("CVE-2024-1086", *fixture_transports(load("CVE-2024-1086"))[:2])
assert kev_intel["kev"] is True and "vendor updates" in kev_intel["kev_required_action"].lower()
fresh_caches()
kev_intel = cve_intel.collect("CVE-2022-2588", *fixture_transports(load("CVE-2022-2588"))[:2])
assert kev_intel["kev"] is False and "kev_required_action" not in kev_intel

print("cve_intel: fixture-driven collect, GHSA/CVE-record/Red Hat/Ubuntu/Debian/kernel-patch parsing, "
      "path->module mapping, wazuh_fetch_text allowlist + HTML stripping + redirect refusal (offline).")

# the Ubuntu CVE JSON lives under /security/cves/ (the bare /security/<id>.json form is a 404)
fresh_caches()
_f, _t, _calls = fixture_transports(load("CVE-2024-6387"))
_intel = cve_intel.collect("CVE-2024-6387", _f, _t)
assert any(s.get("name") == "ubuntu" and s.get("status") == "ok" for s in _intel["sources"]), _intel["sources"]
assert any("LoginGraceTime" in (w.get("text") or "") for w in _intel["workarounds"]), _intel["workarounds"]

# kernel CVEs: the fix patch comes from the canonical (non-redirecting) URL and yields the touched paths
for _cve in ("CVE-2022-2588", "CVE-2024-1086"):
    fresh_caches()
    _f, _t, _calls = fixture_transports(load(_cve))
    _intel = cve_intel.collect(_cve, _f, _t)
    assert _intel["kernel_paths"], (_cve, _intel["sources"])
    assert any(u.startswith(cve_intel.KERNEL_PATCH_URL) and not u.endswith(".patch") for u in _calls), _calls

# CVE records from the Linux CNA link fixes as git.kernel.org/stable/c/<sha>
assert cve_intel._kernel_shas(["https://git.kernel.org/stable/c/a076d745dca8a5f6535cc169e5a06d98beaf5fca"]) == \
    ["a076d745dca8a5f6535cc169e5a06d98beaf5fca"]
