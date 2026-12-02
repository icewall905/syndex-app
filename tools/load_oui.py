#!/usr/bin/env python3
"""Load MAC vendor prefixes (IEEE MA-L) into lab_scout_oui in the Syndex database (db.ssh / db.name
in the site config; sql/scout_inventory.sql).

  tools/load_oui.py [oui.csv]      default: /usr/share/ieee-data/oui.csv (Debian/Ubuntu package ieee-data)

Idempotent: upserts every prefix. Re-run after an `ieee-data` update; the Scout only reads the table.
"""
import csv, os, shlex, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from siteconf import get  # noqa: E402

src = sys.argv[1] if len(sys.argv) > 1 else "/usr/share/ieee-data/oui.csv"
rows = {}
with open(src, newline="", encoding="utf-8", errors="replace") as f:
    for r in csv.DictReader(f):
        p = (r.get("Assignment") or "").strip().upper()
        v = " ".join((r.get("Organization Name") or "").split())[:80]
        if len(p) == 6 and v and all(c in "0123456789ABCDEF" for c in p):
            rows[p] = v.replace("\t", " ").replace("\\", "/")
if len(rows) < 10000:
    sys.exit(f"{src}: only {len(rows)} prefixes - not an IEEE MA-L oui.csv?")
tsv = "".join(f"{p}\t{v}\n" for p, v in sorted(rows.items()))
sql = r"""CREATE TEMP TABLE o (prefix text, vendor text);
\copy o FROM STDIN
""" + tsv + r"""\.
INSERT INTO lab_scout_oui SELECT prefix, vendor FROM o ON CONFLICT (prefix) DO UPDATE SET vendor = EXCLUDED.vendor;
UPDATE lab_scout_device d SET vendor = lab_scout_vendor(d.mac, NULL) WHERE d.vendor IS NULL AND d.mac IS NOT NULL;
SELECT count(*) || ' prefixes' FROM lab_scout_oui;
"""
r = subprocess.run(["ssh", get("db.ssh"), f"su - postgres -c 'psql -d {shlex.quote(get('db.name'))} -X -q -At -v ON_ERROR_STOP=1'"],
                   input=sql.encode(), capture_output=True)
sys.stdout.write(r.stdout.decode(errors="replace")); sys.stderr.write(r.stderr.decode(errors="replace"))
sys.exit(r.returncode)
