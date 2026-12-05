"""Run one native Wiki scheduler pass in the Syndex hub environment."""

import sys

# A host timer can stream this entry point into the hub container.
sys.path.insert(0, "/app")
from native_agents import run_wiki_native
from server import DB_DSN, lab_act, lab_view, local_agent_completion


def main():
    if not DB_DSN:
        raise SystemExit("Native Wiki requires the direct Syndex database connection")
    result = run_wiki_native(lab_act, lab_view, lambda messages: local_agent_completion("wiki", messages, 300))
    if result.get("status") == "error" or result.get("ok") is False:
        raise RuntimeError(result.get("error", "Native Wiki batch did not finish"))


if __name__ == "__main__":
    main()
