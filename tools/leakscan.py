#!/usr/bin/env python3
"""Generic leak scan for the public repo. Needs no site data, so it also runs in CI.

Fails when a tracked file holds something that looks like real site data:
  - an IPv4 address outside the documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) and a few
    well-known ones (loopback, 0.0.0.0, public resolvers, the Android emulator's host alias under android*/)
  - a URL whose host is not an example domain or an allowlisted public service
  - a bare LAN-style name (*.lan, *.local, *.internal) not in the allowlist
  - an e-mail address that is not example.* or a GitHub noreply
  - a personal home path (/home/<user>/, /Users/<user>/)
  - token and private key patterns, credential files, and tracked private site paths

  tools/leakscan.py            scan every tracked file
  tools/leakscan.py FILE...    scan these files
  tools/leakscan.py --staged FILE...  read file contents from the index

A line ending in `leakscan: ok` skips address and path heuristics. Credential detection still runs. tools/sitevals.py check is the
precise companion: it knows the real values from site/values.tsv.
"""
import ipaddress, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")]
OK_IPS = {"0.0.0.0", "8.8.8.8", "1.1.1.1", "9.9.9.9", "255.255.255.255", "255.255.255.0"}
# base addresses of the IANA special-purpose blocks (e.g. a "not globally routable" list in SQL); never a host
OK_IPS |= {"10.0.0.0", "100.64.0.0", "169.254.0.0", "172.16.0.0", "192.0.0.0", "192.88.99.0", "192.168.0.0",
           "198.18.0.0", "224.0.0.0", "240.0.0.0"}
ANDROID_IPS = {".".join(("10", "0", "2", "2"))}  # emulator alias for the host (spelled out: it is also a site range)

# public services the code legitimately links to; a site's own domains never belong here
OK_HOSTS = {
    "github.com", "api.github.com", "raw.githubusercontent.com", "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com",
    "fonts.googleapis.com", "fonts.gstatic.com", "www.w3.org", "schemas.android.com", "services.gradle.org",
    "www.apache.org", "opensource.org", "ubuntu.com", "security-tracker.debian.org", "security.debian.org", "cveawg.mitre.org", "nvd.nist.gov",
    "opencode.ai", "openrouter.ai", "api.openai.com", "ntfy.sh", "api.pushover.net", "catppuccin.com",
    "rosepinetheme.com", "draculatheme.com", "docs.n8n.io", "n8n.io", "docs.docker.com", "developer.android.com",
    "claude.ai", "docs.anthropic.com", "www.google.com", "www.cve.org", "cve.org", "osv.dev", "api.osv.dev", "www.debian.org", "localhost",
    # public CVE / advisory sources (hub/cve_intel.py, read_page allowlist, offline fixtures)
    "access.redhat.com", "bugzilla.redhat.com", "www.suse.com", "www.openwall.com", "lore.kernel.org", "git.kernel.org",
    "www.cisa.gov", "cisa.gov", "api.first.org", "kb.cert.org", "gitlab.com", "sourceware.org", "metacpan.org",
    "www.qualys.com", "www.openssh.com",
}
OK_SUFFIXES = (".example", ".example.net", ".example.org", ".example.com", ".example.edu", ".home.arpa", ".localhost", ".test")
OK_LAN = {"x.lan", "chat.lan"}      # test fixtures

IP_RX = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.]*\d)")
PRIV_PREFIX_RX = re.compile(r"(?<![\w.])((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3})\.(?!\d)")   # 10.1.2. (a /24 prefix)
URL_RX = re.compile(r"\b[a-z][a-z0-9+.-]*://(?:[^/\s@'\"]+@)?([A-Za-z0-9.-]+)")
LAN_RX = re.compile(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:lan|local|internal))\b(?!\.[a-z])", re.I)
MAIL_RX = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
HOME_RX = re.compile(r"(?:/home|/Users)/(?!user\b|you\b|agent\b|<|\$|USER\b)[a-z][a-z0-9_-]*/")

SKIP_FILES = {"tools/leakscan.py"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".jar", ".woff", ".woff2", ".ttf"}
PRIVATE_DIRS = {"site", ".site-build", ".secrets", "hub/data"}
PRIVATE_EXT = {".key", ".pem", ".p12", ".pfx", ".keystore", ".jks", ".apk", ".db", ".sqlite", ".sqlite3"}
SECRET_RX = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
    r"|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"
    r"|\b(?:sk-(?:proj-|ant-|or-v1-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{15,}|AKIA[A-Z0-9]{16}|AIza[\w-]{35})"
    r"|\b(?:(?:syt|sdx)_[A-Za-z0-9_-]{24,}|eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{12,})"
    r"|(?i:\bbearer +[a-z0-9_./+\-=]{24,})"
    r"|://[A-Za-z0-9_.%+-]{1,80}:[^/\s@\"']{1,120}@"
)



def host_ok(h):
    h = h.lower().rstrip(".")
    if h in OK_HOSTS or h.endswith(OK_SUFFIXES) or h in ("example.net", "example.org", "example.com", "example.edu", "home.arpa"):
        return True
    if re.fullmatch(r"[\d.]+", h):
        return True                  # checked as an IP
    return "." not in h              # single-label names (n8n, postgres, host) are compose service names


def ip_ok(s, path):
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return True                  # 999.1.2.3 is a version string, not an address
    if s in OK_IPS or any(a in n for n in DOC_NETS):
        return True
    return s in ANDROID_IPS and path.startswith(("android/", "status-android/"))


def scan_text(path, text):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if SECRET_RX.search(line):
            out.append((path, n, "credential pattern", None))
        if line.rstrip().endswith("leakscan: ok"):
            continue
        flat = line.replace("\\\\.", ".").replace("\\.", ".").replace("[.]", ".")     # regex-escaped addresses too
        for m in IP_RX.finditer(flat):
            if not ip_ok(m.group(1), path):
                out.append((path, n, "address", m.group(1)))
        for m in PRIV_PREFIX_RX.finditer(flat):
            out.append((path, n, "private prefix", m.group(1) + "."))
        for m in URL_RX.finditer(line):
            if not host_ok(m.group(1)):
                out.append((path, n, "url host", m.group(1)))
        for m in LAN_RX.finditer(line):
            if m.group(1).lower() not in OK_LAN and not m.group(1).lower().endswith(OK_SUFFIXES):
                out.append((path, n, "lan name", m.group(1)))
        for m in MAIL_RX.finditer(line):
            d = m.group(1).lower()
            if d.rsplit(".", 1)[-1] in ("service", "socket", "timer", "mount", "target", "path", "slice", "scope"):
                continue             # systemd units (postgresql@17-main.service)
            if not (d.endswith("noreply.github.com") or m.group(0) == "git@github.com" or d.startswith("example.") or d.endswith(OK_SUFFIXES)
                    or d in ("anthropic.com",)):
                out.append((path, n, "e-mail", m.group(0)))
        for m in HOME_RX.finditer(line):
            out.append((path, n, "home path", m.group(0)))
    return out


def tracked():
    r = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True)
    return [p for p in r.stdout.decode().split("\0") if p]


def main(argv):
    staged = argv[:1] == ["--staged"]
    paths = (argv[1:] if staged else argv) or tracked()
    hits = []
    for p in paths:
        rel = os.path.relpath(os.path.join(ROOT, p), ROOT)
        name = os.path.basename(rel)
        ext = os.path.splitext(rel)[1].lower()
        if (any(rel == d or rel.startswith(d + "/") for d in PRIVATE_DIRS)
                or ext in PRIVATE_EXT or name in {".env", "keystore.properties", "secrets.json", "values.tsv"}
                or (name.startswith(".env.") and name != ".env.example")):
            hits.append((rel, 0, "private file path", None))
            continue
        if rel in SKIP_FILES or ext in SKIP_EXT:
            continue
        try:
            if staged:
                b = subprocess.check_output(["git", "show", ":" + rel], cwd=ROOT, stderr=subprocess.DEVNULL)
                contents = b.decode()
            else:
                with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
                    contents = f.read()
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        hits += scan_text(rel, contents)
    for path, n, kind, _ in hits:
        location = f"{path}:{n}" if n else path
        print(f"{location}: {kind}")
    if hits:
        print(f"leakscan: {len(hits)} finding(s). Use an example value (README: Site data) or put it in site/.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
