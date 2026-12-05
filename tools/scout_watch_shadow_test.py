"""Check the passive shadow against fake router commands and failed inputs."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from scout_watch_shadow import MAX_OUTPUT, shadow_poll

with TemporaryDirectory() as tmp:
    path = Path(tmp)
    commands = {
        "arp": "echo '? (192.0.2.2) at a:b:0c:0d:ee:ff on eth0'",
        "cut": "echo '192.0.2.2,a:b:0c:0d:ee:ff,2200,fixture'",
        "wg": """if [ "$3" = latest-handshakes ]; then
echo 'longfixturekey0123456789 1999'
else
echo 'longfixturekey0123456789 198.51.100.1/32'
fi""",
    }
    for name, body in commands.items():
        cmd = path / name
        cmd.write_text("#!/bin/sh\n" + body + "\n")
        cmd.chmod(0o700)

    def simulate(script):
        process = subprocess.run(["sh", "-s"], input=script, capture_output=True, text=True, check=False,
                                 env=os.environ | {"PATH": f"{tmp}:{os.environ['PATH']}"})
        return process.stdout if process.returncode == 0 else None

    success = shadow_poll(simulate, now=2000)
    assert success["status"] == "ok" and success["by_source"] == {"arp": 1, "dhcp": 1, "wg": 1}
    assert "fixture" not in str(success) and "192.0.2.2" not in str(success)
    (path / "cut").write_text("#!/bin/sh\nexit 1\n")
    partial = shadow_poll(simulate, now=2000)
    assert partial["status"] == "partial" and partial["observations"] == 1
    assert partial["sources"]["arp_kea"]["status"] == "read_failed"

inputs = iter(("==ARP\n==KEA\n==END\n", "==WG\n==AL\n==END\n"))
assert shadow_poll(lambda _: next(inputs), now=2000)["status"] == "empty"
inputs = iter(("==ARP\n==KEA", "x" * (MAX_OUTPUT + 1)))
failed = shadow_poll(lambda _: next(inputs), now=2000)
assert failed["status"] == "failed"
assert failed["sources"]["arp_kea"]["status"] == "incomplete"
assert failed["sources"]["wireguard"]["status"] == "output_limit"
print("Scout Watch shadow handles complete, empty, partial, and oversized reads.")
