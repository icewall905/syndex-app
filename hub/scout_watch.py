"""Parse passive router observations for Scout Watch."""
import argparse
import json
import re
import sys
import time

_IPV4 = r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"
_ARP = re.compile(rf"\(({_IPV4})\)\s+([0-9a-f]{{1,2}}(?::[0-9a-f]{{1,2}}){{5}})", re.I)
_HANDSHAKE = re.compile(r"(\S{8,})\s+([0-9]+)")
_ALLOWED_IP = re.compile(rf"(\S{{8,}})\s+({_IPV4})/32")
_FAILED = re.compile(r"^BLOCKED:|SSH tool error|\[exit code [0-9]+")
_SECTIONS = {"==ARP", "==KEA", "==WG", "==AL"}


def parse_router(outputs, now):
    hosts, errors = [], []
    peers, alive = {}, {}
    for output in outputs:
        if _FAILED.search(output):
            errors.append(output[:300])
            continue
        section = ""
        for line in map(str.strip, output.split("\n")):
            if line in _SECTIONS:
                section = line
            elif section == "==ARP":
                if match := _ARP.fullmatch(line):
                    mac = ":".join(octet.zfill(2) for octet in match[2].lower().split(":"))
                    hosts.append({"addr": match[1], "mac": mac, "src": "arp"})
            elif section == "==KEA":
                fields = line.split(",")
                if len(fields) >= 3 and re.fullmatch(_IPV4, fields[0]):
                    try:
                        expires = float(fields[2])
                    except ValueError:
                        continue
                    if expires > now:
                        row = {"addr": fields[0], "mac": fields[1].lower(), "src": "dhcp"}
                        if len(fields) > 3 and (hostname := fields[3].strip()):
                            row["hostname"] = hostname
                        hosts.append(row)
            elif section == "==WG":
                if (match := _HANDSHAKE.fullmatch(line)) and now - int(match[2]) < 900:
                    alive[match[1]] = None
            elif section == "==AL":
                if match := _ALLOWED_IP.fullmatch(line):
                    peers[match[1]] = match[2]
    hosts.extend({"addr": peers[key], "wg": key, "src": "wg"} for key in alive if key in peers)
    return {"hosts": hosts, "errors": errors}


# Only the fixed, existing router evidence sources are read. Check each command
# before printing its section so a failed read cannot look like empty evidence.
ROUTER_READS = (
    ("arp_kea", ("==ARP", "==KEA"), r"""
set -eu
arp_rows=$(arp -an)
kea_rows=$(cut -d, -f1,2,5,9 /var/db/kea/kea-leases4.csv)
echo ==ARP
printf '%s\n' "$arp_rows" | awk '$0 !~ /incomplete/ {print $2, $4}'
echo ==KEA
printf '%s\n' "$kea_rows"
echo ==END
"""),
    ("wireguard", ("==WG", "==AL"), r"""
set -eu
handshakes=$(wg show wg0 latest-handshakes)
allowed=$(wg show wg0 allowed-ips)
echo ==WG
printf '%s\n' "$handshakes" | awk 'NF >= 2 && $2 != 0 {print substr($1,1,16), $2}'
echo ==AL
printf '%s\n' "$allowed" | awk 'NF >= 2 {print substr($1,1,16), $2}'
echo ==END
"""),
)
MAX_OUTPUT = 12_000


def collect_router(read, *, now=None, include_wireguard=True):
    outputs, sources = [], {}
    reads = ROUTER_READS if include_wireguard else ROUTER_READS[:1]
    for source, sections, script in reads:
        t = time.monotonic()
        try:
            output = read(script)
        except (OSError, RuntimeError):
            output = None
        status = "read_failed"
        if output is not None:
            if len(output) > MAX_OUTPUT:
                status = "output_limit"
            else:
                markers = tuple(line for line in output.splitlines() if line.startswith("=="))
                if markers == (*sections, "==END") and output.rstrip().endswith("\n==END"):
                    outputs.append(output)
                    status = "ok"
                else:
                    status = "incomplete"
        sources[source] = {"status": status, "ms": round((time.monotonic() - t) * 1000)}
    return parse_router(outputs, time.time() if now is None else now), sources

def main():
    parser = argparse.ArgumentParser(description="Preview Scout Watch observations from a JSON array on stdin.")
    parser.add_argument("--now", type=float, help="Unix timestamp for comparing a captured run")
    args = parser.parse_args()
    outputs = json.load(sys.stdin)
    if not isinstance(outputs, list) or not all(isinstance(out, str) for out in outputs):
        parser.error("Provide a JSON array of router output strings.")
    result = parse_router(outputs, args.now if args.now is not None else time.time())
    if not result["hosts"]:
        parser.error("No router observations found.")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
