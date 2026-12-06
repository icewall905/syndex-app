#!/usr/bin/env python3
"""Local preview of the hub against the PostgreSQL database set in SYNDEX_DB_DSN (real data and actions).
  tools/preview.py          -> http://127.0.0.1:9458, sign-in disabled
  tools/preview.py --auth   -> http://127.0.0.1:9459, sign-in on, user/password preview/preview
  --port N                  -> listen on N instead
Tokens come from .secrets/ (gitignored)."""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sec = lambda n: open(os.path.join(ROOT, ".secrets", n)).read().strip()
os.environ.update(WAZUH_AGENT_TOKEN=sec("wazuh_token"), LAB_TOKEN=sec("lab_token"),
                  DASHBOARD_USER="preview", DASHBOARD_PASSWORD="preview", OVERSEER_OFF="1")
if not os.environ.get("SYNDEX_DB_DSN"):
    sys.exit("Set SYNDEX_DB_DSN for the preview database")
sys.path.insert(0, os.path.join(ROOT, "hub"))
import server
auth = "--auth" in sys.argv
if not auth:
    server.Handler.authorized = lambda self: True
from http.server import ThreadingHTTPServer
port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else 9459 if auth else 9458   # --port N: another port
print(f"http://127.0.0.1:{port}  (auth {'on' if auth else 'off'})", flush=True)
ThreadingHTTPServer(("127.0.0.1", port), server.Handler).serve_forever()
