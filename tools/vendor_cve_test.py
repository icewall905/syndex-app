"""Vendor CVE sweep (hub/cve_intel.py run_vendor_cve_sweep) and the package collector: offline, fake transports.

Run: python3 tools/vendor_cve_test.py
"""
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hub"), str(ROOT / "tools")]
import collect_inventory  # noqa: E402
import cve_intel as c  # noqa: E402

# version order, checked against dpkg itself where it exists
VERSIONS = ["0", "1.0~rc1", "1.0~rc1-1", "1.0", "1.0-0", "1.0-1", "1.0-1+deb13u1", "1.0a", "1.0+b1", "1.0.1", "1.9.2", "1.9.10",
            "3.4.2", "3.4.3", "3.4.3~bpo12+1", "3.4.10", "7.0.14-33", "9.0.0", "1:0.1", "1:0.1-2"]
SIGN = {"lt": -1, "eq": 0, "gt": 1}
for a in VERSIONS:
    assert c.deb_compare(a, a) == 0
    for b in VERSIONS:
        assert c.deb_compare(a, b) == -c.deb_compare(b, a), (a, b)
        if shutil.which("dpkg"):
            real = next(s for op, s in SIGN.items() if subprocess.run(["dpkg", "--compare-versions", a, op, b]).returncode == 0)
            assert c.deb_compare(a, b) == real, (a, b, real)
assert c.deb_compare("3.4.2", "3.4.3") < 0 < c.deb_compare("3.4.10", "3.4.3")
assert c.deb_compare("3.4.3~bpo12+1", "3.4.3") < 0

assert c.vendor_affected("3.4.2", [{"from": "0", "below": "3.4.3"}]) == (True, "3.4.3")
assert c.vendor_affected("3.4.3", [{"from": "0", "below": "3.4.3"}]) == (False, None)
assert c.vendor_affected("8.2.6", [{"from": "9.0.0", "below": "9.0.3"}]) == (False, None)
assert c.vendor_affected("7.4", [{"from": "7.0", "last": "7.4"}]) == (True, None)
assert c.vendor_affected("8.1", [{"from": "8.0"}]) == (False, None)


def cve(cve_id, items, **extra):
    return {"cve": {"id": cve_id, "vulnStatus": "Awaiting Analysis", "affected": [{"affectedData": items}],
                    "descriptions": [{"lang": "en", "value": "Fixture"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.9, "baseSeverity": "CRITICAL"}}]}, **extra}}


def item(product, versions, vendor="Proxmox Server Solutions GmbH", **extra):
    return {"vendor": vendor, "product": product, "versions": versions, **extra}


BELOW = [{"version": "0", "lessThan": "3.4.3", "status": "affected"}]
BODY = {"totalResults": 6, "vulnerabilities": [
    cve("CVE-2099-10001", [item("spiceterm", BELOW, packageURL="pkg:deb/proxmox/spiceterm")]),
    cve("CVE-2099-10002", [item("pmg-api", [{"version": "0", "lessThan": "8.2.7", "status": "unaffected"},
                                            {"version": "9.0.0", "lessThan": "9.0.3", "status": "affected"}])]),
    cve("CVE-2099-10003", [item("Linux", BELOW, vendor="Linux")]),                       # another vendor's package
    cve("CVE-2099-10004", [item("Proxmox Virtual Environment (VE)", BELOW)]),            # a product, not a package
    cve("CVE-2099-10005", [item("spiceterm", BELOW)], vulnStatus="Rejected"),
    cve("CVE-2099-10006", [item("spiceterm", [{"version": "0", "lessThan": "$(id)", "status": "affected"}])])]}
parsed = c.parse_vendor_cves(BODY)
assert [(p["cve"], p["package"], p["affected"]) for p in parsed] == [
    ("CVE-2099-10001", "spiceterm", [{"from": "0", "below": "3.4.3"}]),
    ("CVE-2099-10002", "pmg-api", [{"from": "9.0.0", "below": "9.0.3"}])], parsed
assert (parsed[0]["severity"], parsed[0]["score"]) == ("critical", 9.9)

# sweep: finds the old version, closes what is fixed or removed, gives no verdict without a fresh inventory
RANGE = [{"from": "0", "below": "3.4.3"}]
CLAIM = {"ok": True, "claimed": True,
         "hosts": [{"host": "192.0.2.10", "packages": {"spiceterm": "3.4.2"}}, {"host": "192.0.2.11", "packages": {"spiceterm": "3.4.3"}},
                   {"host": "192.0.2.12", "packages": {"pve-manager": "9.3.1"}}],
         "open": [{"id": i, "host": h, "package": "spiceterm", "affected": RANGE} for i, h in
                  ((1, "192.0.2.10"), (2, "192.0.2.11"), (3, "192.0.2.12"), (4, "192.0.2.13"))]}


def sweep(reply, claim=CLAIM):
    sent, urls = [], []

    def action(body):
        sent.append(body)
        return claim if body["action"].endswith("_claim") else {"ok": True}

    return c.run_vendor_cve_sweep(action, lambda url: urls.append(url) or reply, now=4_000_000_000), sent, urls


result, sent, urls = sweep((200, BODY))
assert result == {"ok": True} and len(sent) == 2 and "pubStartDate=2096-06-05T" in urls[0], urls
assert [(f["host"], f["cve"], f["installed"], f["fixed"]) for f in sent[1]["findings"]] == [("192.0.2.10", "CVE-2099-10001", "3.4.2", "3.4.3")]
assert sent[1]["fixed"] == [{"id": 2, "version": "3.4.3"}, {"id": 3, "version": None}], sent[1]["fixed"]
for reply in ((503, None), (200, None), (200, {"vulnerabilities": [], "totalResults": 9})):
    result, sent, _ = sweep(reply)
    assert result["ok"] is False and len(sent) == 1, "a failed search must not store anything"
result, sent, urls = sweep((200, BODY), {"ok": True, "claimed": False})
assert not urls and len(sent) == 1

# collector: the shell part parses, and its rows become vendor_packages
subprocess.run(["sh", "-n"], input=collect_inventory.PATCH_COMMAND, text=True, check=True)
OUT = "KRUN\t7.0.14-33-pve\nPM\tapt\nV\tspiceterm\t3.4.2\nV\tpve-manager\t9.3.1\nAPT\t0\n"
with patch.object(collect_inventory, "remote", lambda *a, **k: OUT):
    state = collect_inventory.patch_state("", "192.0.2.10")
assert state["ok"] and state["vendor_packages"] == {"spiceterm": "3.4.2", "pve-manager": "9.3.1"}, state
print("vendor_cve: version order, record parsing, sweep decisions and package collection (offline).")
