#!/usr/bin/env python3
"""Build the public installer and an immutable client release for a Syndex hub."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import shlex
import tarfile

from siteconf import get
from syndex_agent import FILES, MAX_ARCHIVE, MAX_DOWNLOAD, https_origin, write_file


ROOT = Path(__file__).resolve().parents[1]


def publish(source, output, origin):
    origin = https_origin(origin)
    entries = {name: (source / name).read_bytes() for name in FILES}
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(content))
    data = archive.getvalue()
    package = gzip.compress(data, mtime=0)
    if len(data) > MAX_ARCHIVE or len(package) > MAX_DOWNLOAD:
        raise ValueError("This release exceeds the installer's archive limits.")
    digest = hashlib.sha256(package).hexdigest()
    python = entries["tools/syndex_agent.py"].decode()
    marker = "SYNDEx_REPORTING_CLIENT_PYTHON"
    if marker in python.splitlines():
        raise ValueError("Installer source contains the shell delimiter.")
    script = (
        "#!/bin/sh\n"
        "set -eu\n"
        "if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then\n"
        "    echo 'Syndex Reporting Client requires Python 3.9 or later.' >&2\n"
        "    exit 1\n"
        "fi\n"
        f"exec python3 - --origin {shlex.quote(origin)} \"$@\" <<'{marker}'\n"
        + python + "\n" + marker + "\n"
    )
    output.mkdir(parents=True, exist_ok=True)
    write_file(output / f"{digest}.tar.gz", package, 0o644)
    write_file(output / "syndexagent.sh", script.encode(), 0o644)
    write_file(output / "manifest.json", json.dumps({"sha256": digest}).encode(), 0o644)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="directory to publish as the hub's data/reporting-client")
    parser.add_argument("--source", type=Path, default=ROOT, help="trusted release checkout to package")
    args = parser.parse_args()
    print(publish(args.source, args.output, get("site.hub_url", "")))


if __name__ == "__main__":
    main()
