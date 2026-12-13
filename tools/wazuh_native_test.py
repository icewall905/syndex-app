"""Native Wazuh analysis (hub/wazuh_native.py) without a database, model or network: fake transports.

Run: python3 tools/wazuh_native_test.py
"""
import json
import sys
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hub"))
import wazuh_native as w  # noqa: E402
from ssh_guard import decide  # noqa: E402

PAYLOAD = {"group_id": 7, "agent": "192.0.2.20", "rule_id": "23505", "level": 13, "srcip": "",
           "description": "CVE-2026-1234 affects openssl", "fingerprint": "192.0.2.20|23505||CVE-2026-1234",
           "group_count": 1, "first_seen": "2026-12-05T10:00:00Z", "events_24h": 1, "previous_status": "new",
           "same_rule_other_agents_24h": [], "fp_rules_for_rule": [], "context": {"notes": [{"ts": "2026-12-01T09:00", "text": "edge box"}]},
           "alert": {"agent": {"name": "edge", "ip": "192.0.2.20"}, "decoder": {"x": 1},
                     "data": {"vulnerability": {"cve": "CVE-2026-1234", "severity": "High", "cvss": {"cvss3": {"base_score": "7.5"}}}}}}


class Lab:
    def __init__(self, payload=PAYLOAD, context=None, intel=None):
        self.payload, self.context, self.calls, self.steps, self.finish = payload, context or {}, [], [], None
        self.running = []
        self.intel, self.intel_saved = intel, []   # the cached cve_intel row (native_wazuh_cve_intel_get)

    def action(self, body):
        self.calls.append(body)
        act = body["action"]
        if act == "native_wazuh_claim":
            if self.payload is None:
                return {"ok": True, "claimed": False}
            payload, self.payload = self.payload, None
            return {"ok": True, "claimed": True, "id": "8000000000000001", "payload": payload}
        if act == "native_wazuh_cve_intel_get":
            row = {"ok": True}
            if self.intel is not None:
                row.update(intel=self.intel, fetched_at="2026-12-04T10:00:00Z", refresh_after="2027-01-01T00:00:00Z")
            return row
        if act == "native_wazuh_cve_intel_save":
            self.intel_saved.append(body)
            return {"ok": True}
        if act == "native_wazuh_step":
            if body["step"]["s"] == "running":   # SQL keeps a running entry only until the step finishes
                self.running.append(body["step"])
            else:
                self.steps.append(body["step"])
        if act == "native_wazuh_cve_context":
            return {"ok": True, "context": self.context}
        if act == "native_wazuh_finish":
            self.finish = body
            result = body.get("result") or {}
            return {"ok": True, "status": "error" if "error" in body else "partial" if result.get("triage") else "success"}
        return {"ok": True}


def model(*answers):
    answers = list(answers)

    def complete(messages, tools):
        complete.seen.append((messages, tools))
        reply = answers.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return {"choices": [{"message": reply}], "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                "_syndex_model": "fake"}
    complete.seen = []
    return complete


def tool_call(name, **args):
    return {"content": None, "tool_calls": [{"id": "c1", "type": "function",
                                              "function": {"name": name, "arguments": json.dumps(args)}}]}


VERDICT = {"verdict": "needs_action", "severity": "medium", "confidence": 0.7, "summary": "openssl is affected",
           "patch_available": None, "recommendations": [], "proposed_fix": None}
fetched, ssh_calls = [], []


def fetch(url):
    fetched.append(url)
    if "cveawg" in url:
        return 200, {"cveMetadata": {"cveId": "CVE-2026-1234", "state": "PUBLISHED", "dateUpdated": "2026-12-01"},
                     "containers": {"cna": {"title": "OpenSSL bug", "descriptions": [{"lang": "en", "value": "A bug."}],
                                            "references": [{"url": "https://openssl.example.net/adv", "tags": ["vendor-advisory"]},
                                                           {"url": "https://poc.example.net/x", "tags": ["exploit"]},
                                                           {"url": "http://plain.example.net/x"}]}}}
    return 200, {"results": [{"url": "https://tracker.example.net/CVE-2026-1234", "title": "Tracker", "content": "fixed in 3.0.9"},
                             {"url": "https://tracker.example.net/CVE-2026-1234", "title": "dup"}]}


def ssh(host, command, run_id):
    ssh_calls.append((host, command, run_id))
    return "openssl 3.0.2-0ubuntu1.10"


read = lambda name, value: {"slug": value}

# 1. A high CVE without cached research: research is fetched and saved, the analyst uses tools, the verdict is stored.
lab = Lab(context={"package": "openssl", "version": "3.0.2", "same_cve": [
    {"group": 3, "agent": "other", "analyzed_at": "2026-12-01 10:00", "status": "needs_action", "summary": "affected"}]})
complete = model(tool_call("ssh_check", host="192.0.2.20", command="dpkg -l openssl"),
                 tool_call("web_search", query="CVE-2026-1234 ubuntu"), tool_call("wiki_page", slug="edge"),
                 {"content": "<think>hm</think>```json\n" + json.dumps(VERDICT) + "\n```"})
done = w.run_wazuh_analysis(lab.action, complete, ssh, fetch, read, owner="Robin", lab="test lab",
                            search_url="https://search.example.net")
result = lab.finish["result"]
assert done["status"] == "success" and result["verdict"] == "needs_action", lab.finish
assert result["severity"] == "high", "the CVE's own high severity is the floor"
assert result["mitigation_research"]["status"] == "research_incomplete"
assert result["fix_status"] == "not_attempted" and result["actions_taken"] == []
assert "cve_lookups" not in result, "the snippet bundle is gone; intel replaces it"
saved = next(c for c in lab.calls if c["action"] == "native_wazuh_cve_intel_save")
assert saved["cve"] == "CVE-2026-1234", "fresh collect is stored through native_wazuh_cve_intel_save"
assert saved["intel"]["refs"] == [{"url": "https://openssl.example.net/adv", "name": ""}], \
    "exploit/poc-tagged and plain-http references are dropped"
assert [s["name"] for s in saved["intel"]["sources"] if s["status"] == "published"] == ["cve_record"]
assert ssh_calls == [("192.0.2.20", "dpkg -l openssl", "8000000000000001")]
system, user = complete.seen[0][0][0]["content"], complete.seen[0][0][1]["content"]
assert system == w.build_prompt(dict(PAYLOAD, agent="192.0.2.21"), "Other operator", "Other lab")["system"]
assert all(messages[0]["content"] == system for messages, _ in complete.seen)
assert "Use the Affected host field" in system and "{{.ID}}" in system
assert "Operator: Robin\nLab: test lab\nAffected host: 192.0.2.20" in user
assert "ROBIN'S NOTES" in user and "EARLIER ANALYSES OF THIS CVE" in user and "CVE research results (external data" in user
assert "openssl.example.net/adv" in user, "the intel digest carries the surviving reference into the prompt"
assert '"decoder"' not in user
assert complete.seen[-1][1] is not None
assert [s["n"] for s in lab.steps] == ["Build prompt", "CVE research", "Analyze alert", "Check host", "Analyze alert",
                                       "Search web", "Analyze alert", "Read Syndex data", "Analyze alert"], lab.steps
assert lab.steps[3]["tool"] == "ssh_check" and lab.steps[2]["tokens_in"] == 100
assert lab.steps[2]["calls"] == ["ssh_check"]   # Replay: the tool the model chose
# Live: every step was announced as running before it started, the command included
assert [s["n"] for s in lab.running] == [s["n"] for s in lab.steps[1:]], lab.running
assert lab.running[2]["input"] == {"host": "192.0.2.20", "command": "dpkg -l openssl"}

# 2. A fresh cached intel row (native_wazuh_cve_intel_get, refresh_after in the future): no fetch at all;
#    a broken answer becomes a partial report.
fetched.clear()
lab = Lab(intel={"workarounds": [{"text": "Vendor workaround for CVE-2026-1234.", "source_url": "https://vendor.example.net/adv",
                                   "publisher": "Vendor"}],
                 "refs": [{"url": "https://vendor.example.net/adv", "name": "advisory"}], "sources": []})
done = w.run_wazuh_analysis(lab.action, model({"content": "I think it is fine."}), ssh, fetch, read, owner="Robin",
                            search_url="https://search.example.net")
assert fetched == [] and lab.intel_saved == [], "a fresh intel row is reused without collecting or saving"
assert done["status"] == "partial" and lab.finish["result"]["verdict"] == "needs_action"
assert "cve_lookups" not in lab.finish["result"]
assert [s["n"] for s in lab.steps][:2] == ["Build prompt", "CVE research"] and lab.steps[1]["cached"] == "2026-12-04T10:00"

# 3. A model failure: the partial report names it; a non-CVE alert skips research.
plain = {**PAYLOAD, "description": "sshd: brute force", "fingerprint": "edge|5712|203.0.113.9", "alert": {"rule": {"id": "5712"}}}
lab = Lab(payload=plain)
w.run_wazuh_analysis(lab.action, model(TimeoutError("timed out")), ssh, fetch, read, owner="Robin")
assert lab.finish["result"]["summary"].startswith("Investigation incomplete. TimeoutError") and fetched == []
assert not any(c["action"] == "native_wazuh_cve_context" for c in lab.calls)

# Two distinct CVEs on the same host reuse one package read while checking each advisory independently.
deb = {**PAYLOAD, "alert": {"agent": {"ip": "192.0.2.20"}, "data": {"vulnerability": {
    "cve": "CVE-2026-1234", "severity": "High", "package": {"name": "openssl", "version": "3.5.9-1", "type": "deb"},
}}}}
fixture_stamp = ("ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n6.12.1\n"
                 "12345678-1234-1234-1234-123456789abc\n1:2:3:4\n5:6:7:8")
reads, advisories, cache = [], [], {}


def fixture_ssh(host, command, run_id):
    gate = decide(host, command, {"calls": 1, "max_calls": 15, "blocked": 0, "max_blocked": 5,
                                   "max_minutes": 20, "allow": []}, ["192.0.2.0/24"])
    assert gate["allowed"] == "yes", gate
    reads.append(command)
    if "os-release" in command:
        return fixture_stamp
    if command.startswith("dpkg --compare-versions"):
        assert "'3.5.10-1~deb13u1' ge '3.5.10-1~deb13u1'" in command
        return "verified"
    return ("installed|3.5.10-1~deb13u1|openssl|3.5.10-1~deb13u1\n  Candidate: 3.5.10-1~deb13u1\n"
            " *** 3.5.10-1~deb13u1 500\n        500 http://security.debian.org/debian-security trixie-security/main amd64 Packages\n"
            "        100 /var/lib/dpkg/status")


def fixture_osv(url):
    advisories.append(url)
    return 200, {"id": url.rsplit("/", 1)[-1], "affected": [{
        "package": {"name": "openssl", "ecosystem": "Debian:13"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.5.10-1~deb13u1"}]}],
    }]}


for cve, freshness in (("CVE-2026-1234", "live"), ("CVE-2026-1235", "cached")):
    deb["alert"]["data"]["vulnerability"]["cve"] = cve
    lab = Lab(payload=deb)
    w.run_wazuh_analysis(lab.action, model(), fixture_ssh, fixture_osv, read, owner="Robin", package_cache=cache)
    result = lab.finish["result"]
    assert result["policy"] == "verified_distro_fix" and result["evidence_freshness"] == freshness
    assert not result.get("false_positive_rule") and cve in result["summary"]
assert len([u for u in advisories if "-CVE-" in u]) == 2, "one distro OSV record per CVE" \
    and sum(command.startswith("dpkg-query") for command in reads) == 1
# Package state change invalidates the snapshot. A booted kernel must match before the deterministic verdict.
fixture_stamp = fixture_stamp.replace("1:2:3:4", "1:2:3:5")
lab = Lab(payload=deb)
w.run_wazuh_analysis(lab.action, model(), fixture_ssh, fixture_osv, read, owner="Robin", package_cache=cache)
assert lab.finish["result"]["evidence_freshness"] == "live"
assert w.verified_package({"mitigation_applied": ""}, {"source": "linux", "package": "linux-image-6.12.0",
    "kernel": "6.12.1", "archive_version": True}, {"fixed": "6.12.0"}, None, None) is None

# The first affected-host transport failure defers the finding and preserves the timestamped observation.
last_verified = lab.finish["result"]["package_evidence"]
lab = Lab(payload={**deb, "previous_package_evidence": last_verified})
w.run_wazuh_analysis(lab.action, model(), lambda *_: "ssh: connect to host: Connection timed out", fixture_osv, read, owner="Robin")
result = lab.finish["result"]
assert result["triage"] == "awaiting_host" and result["last_verified_package"] == last_verified
assert result["verdict"] == "needs_action" and not result.get("false_positive_rule") and len(lab.steps) == 2

# A batch shares the host read and the model session, while a missing result affects only its own finding.
batch = [deepcopy(deb) for _ in range(3)]
for gid, cve, payload in zip((7, 8, 9), ("CVE-2026-1234", "CVE-2026-1235", "CVE-2026-1236"), batch):
    payload["group_id"] = gid
    payload["alert"]["data"]["vulnerability"]["cve"] = cve


def batch_fetch(url):
    if "api.osv.dev" in url and url.endswith("1234"):
        return fixture_osv(url)
    if "api.osv.dev" in url and url.endswith("1235"):
        return 200, {"id": url.rsplit("/", 1)[-1], "affected": [{
            "package": {"name": "openssl", "ecosystem": "Debian:13"}, "ecosystem_specific": {"status": "needed"}}]}
    return 502, None


reads.clear()
lab = Lab(payload={**batch[0], "batch": batch})
complete = model({"content": json.dumps({"findings": {"8": {
    "summary": "The package remains affected.", "local_exposure": "limited", "evidence": ["Fixture evidence"],
    "patch_available": True, "verdict": "false_positive", "proposed_fix": {"command": "ignored"}
}}})})
w.run_wazuh_analysis(lab.action, complete, fixture_ssh, batch_fetch, read, owner="Robin")
results = lab.finish["results"]
assert sum("os-release" in command for command in reads) == sum(command.startswith("dpkg-query") for command in reads) == 1
assert len(complete.seen) == 1 and lab.calls[0]["batch"] is True
assert results["7"]["policy"] == "verified_distro_fix" and results["7"]["patch_available"] is True
assert results["8"]["verdict"] == "needs_action" and results["8"]["patch_available"] is False
assert results["8"]["local_exposure"] == "limited" and "triage" not in results["8"] and "proposed_fix" not in results["8"]
assert results["9"]["triage"] == "partial" and results["9"]["patch_available"] is None

# An answer cut off at the output limit keeps the findings that came back whole; only the rest stay partial.
reads.clear()
lab = Lab(payload={**batch[0], "batch": batch})
whole = json.dumps({"findings": {"8": {"summary": "The package remains affected.", "local_exposure": "limited",
                                       "evidence": ["Fixture evidence"], "patch_available": True}}})
complete = model({"content": whole[:-2] + ', "9": {"summary": "The answer stops in the mid'})
w.run_wazuh_analysis(lab.action, complete, fixture_ssh, batch_fetch, read, owner="Robin")
results = lab.finish["results"]
assert results["8"]["verdict"] == "needs_action" and results["8"]["local_exposure"] == "limited", results["8"]
assert results["9"]["triage"] == "partial" and "JSONDecodeError" not in json.dumps(results["9"])
try:
    w.batch_findings('{"findings": {"8": {"summary": "cut', {"8": {}})
    raise AssertionError("an answer with no whole finding must still fail")
except ValueError:
    pass

lab = Lab(payload={**batch[0], "batch": batch})
batch[0]["previous_package_evidence"] = last_verified
w.run_wazuh_analysis(lab.action, model(), lambda *_: "ssh: connect to host: Connection timed out",
                     batch_fetch, read, owner="Robin")
assert all(result["triage"] == "awaiting_host" for result in lab.finish["results"].values())
assert lab.finish["results"]["7"]["last_verified_package"] == last_verified

# Ubuntu's signed kernel maps to the advisory source only with an exact vendor build link.
kernel = {"name": "linux-image-7.0.0-48-generic", "version": "7.0.0-48.48", "type": "deb"}
ubuntu_stamp = fixture_stamp.replace("ID=debian", "ID=ubuntu").replace("VERSION_ID=13", "VERSION_ID=26.04").replace(
    "VERSION_CODENAME=trixie", "VERSION_CODENAME=resolute").replace("6.12.1", "7.0.0-48-generic")
kernel_rows = ("installed|7.0.0-48.48|linux-signed|7.0.0-48.48|linux (= 7.0.0-48.48)\n"
               " Candidate: 7.0.0-48.48\n *** 7.0.0-48.48 500\n"
               "  500 http://ubuntu.com/ubuntu resolute-security/main amd64 Packages\n")
trace = lambda _tool, _step, _type, callback, _input: callback()
facts = w.package_snapshot("192.0.2.20", kernel, lambda _host, cmd: ubuntu_stamp if "os-release" in cmd else kernel_rows,
                           trace, {})
assert facts["source"] == "linux-signed" and facts["built_using_source"] == "linux"
other_facts = w.package_snapshot("192.0.2.20", kernel, lambda _host, cmd: ubuntu_stamp if "os-release" in cmd else
                                 kernel_rows.replace("linux (= 7.0.0-48.48)", "linux (= 7.0.0-48.47)"), trace, {})
assert "built_using_source" not in other_facts
ubuntu_osv = {"id": "UBUNTU-CVE-2026-1234", "affected": [{
    "package": {"name": "linux", "ecosystem": "Ubuntu:26.04:LTS"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
assert w.distro_advisory(lambda _: (200, ubuntu_osv), "CVE-2026-1234", other_facts) == {}
advisory = w.distro_advisory(lambda _: (200, ubuntu_osv), "CVE-2026-1234", facts)
assert advisory["source_package"] == "linux" and advisory["no_published_fix"] is True and advisory["fixed"] is None

# Ubuntu universe packages appear only in OSV's Pro ecosystem; that record is used, marked as the Pro channel.
pro_osv = {"id": "UBUNTU-CVE-2026-1234", "affected": [{
    "package": {"name": "linux", "ecosystem": "Ubuntu:Pro:26.04:LTS"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.0.0-49.49"}]}]}]}
advisory = w.distro_advisory(lambda _: (200, pro_osv), "CVE-2026-1234", facts)
assert advisory["channel"] == "ubuntu-pro" and advisory["fixed"] == "7.0.0-49.49", advisory

# Debian's signed kernel maps to linux through Built-Using; the fixed-version compare uses that linux version.
debian_kernel = {"name": "linux-image-6.12.1+deb13-amd64", "version": "6.12.1-1", "type": "deb"}
debian_rows = ("installed|6.12.1-1|linux-signed-amd64|6.12.1+1|linux (= 6.12.1-1)\n"
               " Candidate: 6.12.1-1\n *** 6.12.1-1 500\n"
               "  500 http://security.debian.org/debian-security trixie-security/main amd64 Packages\n")
debian_facts = w.package_snapshot("192.0.2.20", debian_kernel,
                                  lambda _host, cmd: fixture_stamp if "os-release" in cmd else debian_rows, trace, {})
assert debian_facts["built_using_source"] == "linux" and debian_facts["built_using_version"] == "6.12.1-1", debian_facts
meta = w.package_snapshot("192.0.2.20", {**debian_kernel, "name": "linux-image-amd64"},
                          lambda _host, cmd: fixture_stamp if "os-release" in cmd else debian_rows, trace, {})
assert "built_using_source" not in meta

# A duplicate model request reuses the bounded evidence in context, with the original output available in Replay.
lab = Lab(payload=plain)
same = tool_call("ssh_check", host="192.0.2.20", command="uptime")
complete = model(same, same, {"content": json.dumps(VERDICT)})
calls_before = len(ssh_calls)
w.run_wazuh_analysis(lab.action, complete, lambda *args: (ssh_calls.append(args), "observed " + "x" * 8000)[1],
                     fetch, read, owner="Robin")
assert len(ssh_calls) == calls_before + 1 and len(lab.steps[2]["output"]) >= 4000
assert "Remaining guarded SSH calls" in complete.seen[-1][0][-1]["content"]
assert all(len(message["content"]) < 4000 for message in complete.seen[-1][0][2:])

# 4. web_search: at most four searches, and none after a provider error; no search_url means no search.
calls = [tool_call("web_search", query=f"q{i}") for i in range(6)] + [{"content": json.dumps({**VERDICT, "severity": "low"})}]
lab, fetched[:] = Lab(payload=plain), []
w.run_wazuh_analysis(lab.action, model(*calls), ssh, fetch, read, owner="Robin", search_url="https://search.example.net")
assert len(fetched) == w.MAX_SEARCHES == 6 and lab.finish["result"]["severity"] == "low"
errors = lambda u: (fetched.append(u), (429, None))[1]
lab, fetched[:] = Lab(payload=plain), []
w.run_wazuh_analysis(lab.action, model(*calls), ssh, errors, read, owner="Robin", search_url="https://search.example.net")
assert len(fetched) == 1
lab, fetched[:] = Lab(payload=plain), []
w.run_wazuh_analysis(lab.action, model(*calls), ssh, fetch, read, owner="Robin")
assert fetched == []

# Authentication failure defers the batch without model/advisory work or repeated SSH.
auth_calls = []
host_cache = {}
def auth_ssh(host, command, run_id):
    auth_calls.append(host)
    return "agent@192.0.2.20: Permission denied (publickey,password)."

for _ in range(2):
    lab = Lab(payload={**batch[0], "batch": batch})
    w.run_wazuh_analysis(lab.action, model(), auth_ssh, batch_fetch, read, owner="Robin",
                        package_cache=host_cache)
    assert all(result["triage"] == "awaiting_host" and "SSH credentials" in result["summary"]
               for result in lab.finish["results"].values())
assert auth_calls == ["192.0.2.20"]

# A slow read consumes the investigation window. Finish with its results and skip the rest of the batch.
first = tool_call("ssh_check", host="192.0.2.20", command="uptime")
second = tool_call("ssh_check", host="192.0.2.20", command="df -h")["tool_calls"][0]
first["tool_calls"].append({**second, "id": "c2"})
complete = model(first, {"content": "The host is reachable."})
clock = [0]
commands = []


def slow_read(host, command):
    commands.append(command)
    clock[0] = 300
    return "host responded"


with patch.object(w.time, "monotonic", side_effect=lambda: clock[0]):
    answer, error = w.analyst({"system": "Use the tools.", "user": "Check the host."}, complete,
                             lambda step: None, slow_read, None, None, "", deadline=600)
assert (answer, error) == ("The host is reachable.", None) and commands == ["uptime"]
messages, offered = complete.seen[-1]
assert all(tool["function"]["name"] != "ssh_check" for tool in offered)
assert any("Insufficient time" in message["content"] for message in messages if message["role"] == "tool")

# More than the former whole-run limit of 40 tool calls / 30 model turns can
# finish normally. A guarded SSH refusal still leaves other evidence accessible.
reads = []
complete = model(
    tool_call("ssh_check", host="192.0.2.20", command="uptime"),
    *(tool_call("wiki_search", query=f"fixture {i}") for i in range(45)),
    {"content": "Report completed with Syndex evidence."},
)
answer, error = w.analyst(
    {"system": "Use the tools.", "user": "Check the host.", "host": "192.0.2.20"}, complete,
    lambda step: None, lambda host, command: "BLOCKED: TOOL BUDGET USED", None,
    lambda name, value: reads.append(value) or {}, "", state={},
)
assert (answer, error) == ("Report completed with Syndex evidence.", None)
assert len(reads) == 45 and all(
    "ssh_check" not in {tool["function"]["name"] for tool in offered} for _, offered in complete.seen[1:]
)

# A repeated identical read (compaction dropped it from the prompt) is answered from the record without a new call;
# past MAX_REPEAT_READS the tools are withdrawn so the model has to report.
reads = []
complete = model(
    tool_call("howto", target="192.0.2.20"),
    *(tool_call("howto", target="192.0.2.20") for _ in range(w.MAX_REPEAT_READS + 1)),
    {"content": "Report from recorded evidence."},
)
answer, error = w.analyst(
    {"system": "Use the tools.", "user": "Check the host.", "host": "192.0.2.20"}, complete,
    lambda step: None, lambda host, command: "ok", None,
    lambda name, value: reads.append(value) or {"recipe": "fixture howto"}, "", state={},
)
assert (answer, error) == ("Report from recorded evidence.", None) and reads == ["192.0.2.20"], reads
assert complete.seen[-1][1] is None, "tools were still offered after the repeat limit"
assert any("Recorded result: " in m["content"] and "fixture howto" in m["content"]
           for m in complete.seen[2][0] if m["role"] == "user"), complete.seen[2][0][-2:]

# A valid final report made with tools disabled by time is kept as a verdict.
lab = Lab(payload=plain)
clock = [0]
answer_only = model({"content": json.dumps(VERDICT)})

run_analyst = w.analyst

def enter_report_window(*args, **kwargs):
    clock[0] = w.RUN_SECONDS - w.MODEL_SECONDS - 1
    return run_analyst(*args, **kwargs)

with patch.object(w, "analyst", enter_report_window), \
     patch.object(w.time, "monotonic", side_effect=lambda: clock[0]):
    w.run_wazuh_analysis(lab.action, answer_only, ssh, fetch, read, owner="Robin")
assert answer_only.seen[0][1] is None
assert lab.finish["result"]["summary"].endswith(VERDICT["summary"]) and not lab.finish["result"].get("triage"), lab.finish

# 5. Parse Verdict edge cases.
p = {"cve": None}
assert w.parse_verdict('{"verdict":"benign","summary":"x"} }</body>', p)["verdict"] == "benign"
assert w.parse_verdict('note {"verdict":"benign","summary":"a } b \\" {"} trailing {', p)["summary"] == 'a } b " {'
assert w.parse_verdict('{"verdict":"maybe"}', p)["verdict"] == "error"
crit = w.parse_verdict(json.dumps({**VERDICT, "patch_available": True}), {"cve": "CVE-1", "cve_severity": "critical"})
assert crit["severity"] == "critical" and "mitigation_research" not in crit

# 6. A run that stopped (canceled, lease lost) ends quietly: no finish.
lab = Lab(payload=plain)
real = lab.action
lab.action = lambda body: {"ok": False} if body["action"] == "native_wazuh_step" else real(body)
assert w.run_wazuh_analysis(lab.action, model({"content": "{}"}), ssh, fetch, read, owner="Robin")["status"] == "stopped"
assert lab.finish is None

# 7. Repair stage: an OOM-killed container that is still stopped is proposed as an enrolled container_start.
cid = "a" * 64
oom = {**plain, "alert": {"rule": {"id": "100"}, "full_log": f"Memory cgroup out of memory: oom_memcg=/system.slice/docker-{cid}.scope"}}
proposed = []
inspect = lambda host, command, run_id: (ssh_calls.append(command), "/web exited true")[1]
lab = Lab(payload=oom)
w.run_wazuh_analysis(lab.action, model({"content": json.dumps({**VERDICT, "summary": "web was OOM killed"})}), inspect, fetch,
                     read, owner="Robin", propose=lambda run_id, fields: (proposed.append((run_id, fields)), {"ok": True, "id": 41})[1])
result = lab.finish["result"]
assert proposed[0][1]["template"] == "container_start:web" and proposed[0][1]["host"] == "192.0.2.20"
assert ssh_calls[-1].endswith(cid) and result["guarded_plan_ready"] is True and result["native_repair_request"] == 41
assert result["summary"] == "web was OOM killed"
assert [x["n"] for x in lab.steps][-2:] == ["Check host", "Queue repair proposal"]
# not stopped any more, or the proposal refused: no plan, the summary says so
lab = Lab(payload=oom)
w.run_wazuh_analysis(lab.action, model({"content": json.dumps(VERDICT)}), lambda h, c, r: "/web running false", fetch, read,
                     owner="Robin", propose=lambda run_id, fields: {"ok": True, "id": 1})
assert lab.finish["result"]["guarded_plan_ready"] is False
assert lab.finish["result"]["summary"].startswith("No one-click repair verified. ")
lab = Lab(payload=oom)
w.run_wazuh_analysis(lab.action, model({"content": json.dumps(VERDICT)}), inspect, fetch, read, owner="Robin",
                     propose=lambda run_id, fields: {"ok": False, "error": "Standard repair target is not enrolled"})
assert lab.finish["result"]["guarded_plan_ready"] is False and "not enrolled" in lab.finish["result"]["repair_blocked"]
# a CVE mitigation written by the agent goes to manual review, commands are dropped from the recommendations
res = w.repair_stage({"cve": "CVE-1", "host": "h", "mitigation_applied": ""}, "", {
    "verdict": "needs_action", "summary": "s", "proposed_fix": {"cve_change": "mitigate", "command": "x"},
    "recommendations": [{"action": "a", "command": "rm x"}]}, None, None)
assert res["proposed_fix"] is None and res["mitigation_research"]["status"] == "manual_review"
assert res["recommendations"][1]["command"] is None and res["recommendations"][0]["action"].startswith("Mitigation plan needs")
# a mitigation already in place keeps the finding open with the weekly patch check
res = w.repair_stage({"cve": "CVE-1", "host": "h", "mitigation_applied": "2026-11-01T00:00"}, "",
                     {"verdict": "benign", "summary": "ok", "patch_available": False, "false_positive_rule": {"x": 1}}, None, None)
assert res["verdict"] == "needs_action" and res["false_positive_rule"] is None
assert res["summary"].startswith("No one-click repair verified. Temporary mitigation in place since 2026-11-01. No patch")

# 8. Nothing queued.
assert w.run_wazuh_analysis(Lab(payload=None).action, model(), ssh, fetch, read, owner="Robin") == {"ok": True, "claimed": False}
# 9. Follow-up question (Investigate): read-only ssh_check loop, plain-text answer, failures stored as answers.
class Check:
    def __init__(self, payload, stop=False):
        self.payload, self.stop, self.steps, self.answer = payload, stop, [], None
        self.running = []

    def action(self, body):
        act = body["action"]
        if act == "native_wazuh_check_claim":
            if self.payload is None:
                return {"ok": True, "claimed": False}
            payload, self.payload = self.payload, None
            return {"ok": True, "claimed": True, "id": "8000000000000009", "payload": payload}
        if self.stop:
            return {"ok": False, "error": "Native Wazuh check is no longer active"}
        if act == "native_wazuh_step":
            if body["step"]["s"] == "running":   # SQL keeps a running entry only until the step finishes
                self.running.append(body["step"])
            else:
                self.steps.append(body["step"])
        if act == "native_wazuh_answer":
            self.answer = body
            return {"ok": True, "status": "error" if body["failed"] else "success"}
        return {"ok": True}


QUESTION = {"activity_id": 3, "question": "Is nginx still failing?",
            "group": {"id": 7, "agent": "edge", "description": "nginx crash", "rule_id": "1", "max_level": 10,
                      "status": "needs_action", "summary": "crashed"},
            "alert": {"agent": {"name": "edge", "ip": "192.0.2.20"}}, "context": {"checks": [{"question": "q", "answer": "a"}]}}
ssh_calls.clear()
check, m = Check(QUESTION), model(tool_call("ssh_check", host="192.0.2.20", command="systemctl status nginx"),
                                   {"content": "<think>x</think>Answer: no.\nFindings: active.\nNext: nothing."})
w.run_wazuh_check(check.action, m, ssh, owner="Robin")
system, user = m.seen[0][0][0]["content"], m.seen[0][0][1]["content"]
assert "SENTINEL-CHECK" in system and system == w.build_check_prompt(QUESTION, "Other operator")["system"]
assert "Question from Robin: Is nginx still failing?" in user and 'try "192.0.2.20"' in user and "EARLIER READ-ONLY CHECKS" in user
assert [t["function"]["name"] for t in m.seen[0][1]] == ["ssh_check"]
assert ssh_calls == [("192.0.2.20", "systemctl status nginx", "8000000000000009")]
assert check.answer["answer"] == "Answer: no.\nFindings: active.\nNext: nothing." and check.answer["failed"] is False
assert [x["n"] for x in check.steps] == ["Build check prompt", "Investigate", "Check host", "Investigate"]
check = Check(QUESTION)
w.run_wazuh_check(check.action, model(TimeoutError("timed out")), ssh, owner="Robin")
assert check.answer["failed"] is True and check.answer["answer"].startswith("Check failed: TimeoutError")
check = Check(QUESTION)
w.run_wazuh_check(check.action, model({"content": "  "}), ssh, owner="Robin")
assert check.answer == {"slug": "wazuh", "id": "8000000000000009", "action": "native_wazuh_answer",
                        "answer": "Check produced no answer.", "failed": True}
check = Check(QUESTION, stop=True)
assert w.run_wazuh_check(check.action, model(), ssh, owner="Robin") == {"ok": False, "status": "stopped"}
assert w.run_wazuh_check(Check(None).action, model(), ssh, owner="Robin") == {"ok": True, "claimed": False}

# 10. Shadow: the saved payload is analysed with writes disabled and compared on decision.
writes = []
row = w.shadow_analysis({"payload": dict(PAYLOAD, alert={"agent": {"ip": "192.0.2.20"}}, description="sshd brute force",
                                         fingerprint="x"), "legacy": {"verdict": "benign", "severity": "low"}},
                        model(tool_call("ssh_check", host="192.0.2.20", command="uptime"),
                              {"content": '{"verdict":"benign","severity":"low","confidence":80,"summary":"ok"}'}),
                        lambda host, command: writes.append((host, command)) or "up 3 days", fetch, lambda *a: {},
                        owner="Robin")
assert writes == [("192.0.2.20", "uptime")]
assert row["native"] == {"verdict": "benign", "severity": "low", "fp_rule": False, "summary": "ok", "tool_calls": 1,
                         "blocked": 0, "repair_proposed": False}
bad = dict(row, group_id=8, native=dict(row["native"], verdict="error"))
report = w.shadow_report([row, bad])
assert (report["groups"], report["verdict_agree"], report["severity_agree"], report["native_errors"]) == (2, 1, 1, 1)
assert report["disagreements"] == [bad]
# 11. WP4 mitigation research parsing: the checklist rule (no_verified_option only when a-e are all "none"
#     and nothing is "unavailable"), status normalization and parse failures.
assert w.checklist_allows_no_option({k: "none" for k in "abcdef"}) is True
assert w.checklist_allows_no_option({**{k: "none" for k in "abcde"}, "f": "found"}) is True   # f is manual-only
assert w.checklist_allows_no_option({**{k: "none" for k in "abcde"}, "f": "unavailable"}) is False
assert w.checklist_allows_no_option({**{k: "none" for k in "bcdef"}, "a": "found"}) is False
assert w.checklist_allows_no_option({"a": "none", "b": "none", "c": "none", "d": "none", "e": "unavailable", "f": "none"}) is False
assert w.checklist_allows_no_option(None) is False and w.checklist_allows_no_option("x") is False


def research_answer(status, checklist, options=None):
    return json.dumps({"mitigation_research": {"status": status, "sources": [{"url": "https://vendor.example.net/a", "finding": "f"}],
                                               "blocker": ""},
                       "checklist": checklist, "options": options or []})


all_none = {k: "none" for k in "abcdef"}
parsed = w.parse_mitigation_research(research_answer("no_verified_option", all_none))
assert parsed["mitigation_research"]["status"] == "no_verified_option" and parsed["checklist"] == all_none
parsed = w.parse_mitigation_research(research_answer("no_verified_option", {**all_none, "b": "found"}))
assert parsed["mitigation_research"]["status"] == "research_incomplete" and "Checklist" in parsed["mitigation_research"]["blocker"]
parsed = w.parse_mitigation_research(research_answer("no_verified_option", {**all_none, "e": "unavailable"}))
assert parsed["mitigation_research"]["status"] == "research_incomplete"
parsed = w.parse_mitigation_research(research_answer("documented_workaround", {k: "found" for k in "abcde"} | {"f": "none"},
                          [{"template": "cve_module_block:sctp", "source_url": "https://github.com/torvalds/linux/commit/e4b8b1c9a0d2f3e4a5b6c7d8e9f0a1b2c3d4e5f6"}]))
assert parsed["mitigation_research"]["status"] == "documented_workaround" and parsed["options"][0]["template"] == "cve_module_block:sctp"
parsed = w.parse_mitigation_research(research_answer("bogus_status", all_none))
assert parsed["mitigation_research"]["status"] == "research_incomplete"
parsed = w.parse_mitigation_research("not json at all", TimeoutError("timed out"))
assert parsed["parse_failed"] is True and parsed["mitigation_research"]["status"] == "research_incomplete" \
    and "timed out" in parsed["mitigation_research"]["blocker"]
parsed = w.parse_mitigation_research('{"checklist": {"a": "maybe"}}')   # invalid values become "unavailable"
assert parsed["checklist"] == {k: "unavailable" for k in "abcdef"}

# 12. probe_matched: did a catalog probe match on the host (read-only output only)?
entry = lambda kind, name: {"kind": kind, "name": name}
assert w.probe_matched(entry("cve_module_block", "sctp"),
                       "sctp: /lib/modules/6.1.0/kernel/net/sctp/sctp.ko\n--builtin--\n--lsmod--\n") is True
assert w.probe_matched(entry("cve_module_block", "sctp"),
                       "sctp: /lib/modules/6.1.0/kernel/net/sctp/sctp.ko\n--builtin--\nsctp.ko\n--lsmod--\n") is False
assert w.probe_matched(entry("cve_module_block", "sctp"),
                       "sctp: /lib/modules/6.1.0/kernel/net/sctp/sctp.ko\n--builtin--\n--lsmod--\nsctp 20480 0\n") is False
assert w.probe_matched(entry("cve_module_block", "sctp"), "sctp: none\n--builtin--\n--lsmod--\n") is False
assert w.probe_matched(entry("cve_module_block", "sctp"), "BLOCKED: no") is False
assert w.probe_matched(entry("cve_sysctl", "user.max_user_namespaces=0"), "7\n") is True
assert w.probe_matched(entry("cve_sysctl", "user.max_user_namespaces=0"), "0\n") is False
assert w.probe_matched(entry("cve_sysctl", "user.max_user_namespaces=0"), "7\nconsumer:docker\n") is False
assert w.probe_matched(entry("cve_sysctl", "user.max_user_namespaces=0"), "7\nrunning:podman\n") is False
assert w.probe_matched(entry("cve_pkg_remove", "libjson-xs-perl"), "Remv libjson-xs-perl [4.030-1]\n") is True
assert w.probe_matched(entry("cve_pkg_remove", "libjson-xs-perl"), "Remv a [1]\nRemv libjson-xs-perl [1]\n") is False
assert w.probe_matched(entry("cve_pkg_remove", "libjson-xs-perl"), "Remv libjson-xs-perl [1]\nmapped:/usr/lib/x.so\n") is False
assert w.probe_matched(entry("cve_sshd_option", "LoginGraceTime=0"), "logingracetime 120\n") is True
assert w.probe_matched(entry("cve_sshd_option", "LoginGraceTime=0"), "logingracetime 0\n") is False
assert w.probe_matched(entry("cve_sshd_option", "AcceptEnv=-"), "acceptenv LANG\n") is True
assert w.probe_matched(entry("cve_sshd_option", "AcceptEnv=-"), "port 22\n") is False
assert w.probe_matched(entry("cve_unit_mask", "sshd.service"), "active\nenabled\n") is True
assert w.probe_matched(entry("cve_unit_mask", "sshd.service"), "inactive\ndisabled\n") is False
assert w.probe_matched(entry("cve_setuid_strip", "/usr/bin/pkexec"), "4755 root /usr/bin/pkexec\nsetuid-present\n") is True
assert w.probe_matched(entry("cve_setuid_strip", "/usr/bin/pkexec"), "755 root /usr/bin/pkexec\n") is False
assert w.probe_matched(entry("unknown_kind", "x"), "anything") is False

# 13. repair_stage keeps template-based cve_* mitigations (they have a native executor); LLM-script ones still
#     drop to manual_review (covered above).
assert w._cve_template_plan({"template": "cve_module_block:sctp"}) is True
assert w._cve_template_plan({"template": "cve_sysctl:user.max_user_namespaces=0"}) is True
assert w._cve_template_plan({"template": "container_start:web"}) is False
assert w._cve_template_plan({"template": None}) is False and w._cve_template_plan({}) is False
res = w.repair_stage({"cve": "CVE-1", "host": "h", "mitigation_applied": ""}, "", {
    "verdict": "needs_action", "summary": "s", "mitigation_research": {"status": "compensating_control"},
    "proposed_fix": {"cve_change": "mitigate", "template": "cve_module_block:sctp", "command": "...", "undo": "..."}},
    None, None)
assert res["proposed_fix"]["template"] == "cve_module_block:sctp", "template plans are not dropped any more"
assert res["mitigation_research"]["status"] == "compensating_control"
res = w.repair_stage({"cve": "CVE-1", "host": "h", "mitigation_applied": ""}, "", {
    "verdict": "needs_action", "summary": "s",
    "proposed_fix": {"cve_change": "mitigate", "command": "rm -rf /"}}, None, None)
assert res["proposed_fix"] is None and res["mitigation_research"]["status"] == "manual_review"

# 14. kernel mitigation sweep: intel paths -> one probe per host -> one cve_module_block per unused module
sweep_calls = []
sweep_intel = {"CVE-2026-10001": ["net/sctp/sm_make_chunk.c"], "CVE-2026-10002": ["net/sctp/outqueue.c"],
               "CVE-2026-10003": ["net/sched/cls_route.c"], "CVE-2026-10004": ["drivers/gpu/drm/i915/x.c"]}


def sweep_action(body):
    sweep_calls.append(body)
    act = body["action"]
    if act == "native_wazuh_kernel_sweep_claim":
        return {"ok": True, "claimed": True, "id": "77", "hosts": [{"host": "192.0.2.9", "groups": [
            {"id": i, "cve": c, "package": "linux-image-7.0.0-48-generic"} for i, c in enumerate(sweep_intel, 1)]}]}
    if act == "native_wazuh_cve_intel_get":
        return {"ok": True, "intel": {"kernel_paths": sweep_intel[body["cve"]]}, "refresh_after": "2999-01-01T00:00:00Z"}
    return {"ok": True}


probe_out = ("sctp: /lib/modules/7.0/kernel/net/sctp/sctp.ko\ncls_route: /lib/modules/7.0/kernel/net/sched/cls_route.ko\n"
             "i915: /lib/modules/7.0/kernel/drivers/gpu/drm/i915/i915.ko\n--builtin--\n--lsmod--\n"
             "Module                  Size  Used by\ni915  4000000  3\n")
sweep_props = []
res = w.run_kernel_mitigation_sweep(
    sweep_action, lambda host, cmd, run_id: probe_out, lambda url: (404, None),
    propose=lambda run_id, fields: (sweep_props.append(fields), {"ok": True, "id": "1"})[1],
    networks=["192.0.2.0/24"], protected_hosts=(), fetch_text=lambda url, allow=None: (404, None), read_page_extra_hosts=[])
by_mod = {p["template"]: p for p in sweep_props}
assert set(by_mod) == {"cve_module_block:sctp", "cve_module_block:cls_route"}, by_mod
assert by_mod["cve_module_block:sctp"]["covers"] == ["CVE-2026-10001", "CVE-2026-10002"]
assert "i915" not in json.dumps(sweep_props), "a loaded (in use) module is never proposed"
finish = [c for c in sweep_calls if c["action"] == "native_wazuh_finish"][-1]
assert "2 module block(s) proposed" in finish["summary"] and finish["report"][0]["skipped"][0]["module"] == "i915"
# a module an earlier block already covers (install ... /bin/false in modprobe.d) is not proposed again
sweep_calls.clear()
sweep_props.clear()
w.run_kernel_mitigation_sweep(
    sweep_action, lambda host, cmd, run_id: probe_out + "--blocked--\ninstall sctp /bin/false\n", lambda url: (404, None),
    propose=lambda run_id, fields: (sweep_props.append(fields), {"ok": True, "id": "1"})[1],
    networks=["192.0.2.0/24"], protected_hosts=(), fetch_text=lambda url, allow=None: (404, None), read_page_extra_hosts=[])
assert [p["template"] for p in sweep_props] == ["cve_module_block:cls_route"], sweep_props
finish = [c for c in sweep_calls if c["action"] == "native_wazuh_finish"][-1]
assert {"module": "sctp", "reason": "already blocked", "covers": 2} in finish["report"][0]["skipped"], finish
assert w.probe_matched(entry("cve_module_block", "sctp"), probe_out + "--blocked--\ninstall sctp /bin/false\n") is False
assert w.run_kernel_mitigation_sweep(lambda b: {"ok": True, "claimed": False}, None, None,
                                     fetch_text=lambda *a: (0, None), read_page_extra_hosts=[]) == \
    {"ok": True, "claimed": False}

print("Native Wazuh analysis: prompt, CVE intel digest and cache, tool loop and budgets, verdict parsing, "
      "mitigation-research checklist rule, probe matching, template-mitigation repair stage, stop handling, "
      "follow-up checks, shadow.")
