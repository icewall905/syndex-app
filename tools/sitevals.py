#!/usr/bin/env python3
"""Site values: this public repo holds example values; the real ones live in site/ (a private checkout).

site/values.tsv maps them, one per line:  kind <TAB> real <TAB> example
  kind = text   replaced wherever it occurs (addresses, domains)
         word   replaced only as a whole word (names)
         scrub  real -> example only (old secrets); never written back
Entries with dots also match regex-escaped (10\\.0\\.1), and entries with a backslash also with every backslash
doubled (regexes inside JSON strings).

  tools/sitevals.py run CMD [ARGS]  render the repo into .site-build/ (examples -> real) and run CMD there;
                                deploy.sh, pull.sh, push_workflow.py, preview.py ... call this themselves
  tools/sitevals.py check [--staged] [PATHS]   fail if a real value is in a tracked file (default: the whole repo)
  tools/sitevals.py scrub FILE...   rewrite files in place, real -> example
"""
import os, re, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE = os.environ.get("SYNDEX_SITE", os.path.join(ROOT, "site"))
BUILD = os.path.join(ROOT, ".site-build")
SKIP_DIRS = {".git", ".site-build", "site", "android", "status-android", "__pycache__", "node_modules", ".gradle", "build"}


def load(path=None):
    rows = []
    for line in open(path or os.path.join(SITE, "values.tsv"), encoding="utf-8"):
        if not line.strip() or line.startswith("#"):
            continue
        kind, real, example = line.rstrip("\n").split("\t")
        rows.append((kind, real, example))
        if "." in real and kind != "word" and "\\" not in real:   # regex-escaped too: 10\.0\.1 (and 10\\.0\\.1 in JSON, below)
            rows.append((kind, real.replace(".", "[.]"), example.replace(".", "[.]")))
            rows.append((kind, real.replace(".", "\\."), example.replace(".", "\\.")))
            real, example = rows[-1][1], rows[-1][2]
        if "\\" in real:
            rows.append((kind, real.replace("\\", "\\\\"), example.replace("\\", "\\\\")))
    return rows


def _compile(pairs):
    """One regex pass, longest key first, so a value is never replaced twice."""
    table, alts = {}, []
    for kind, src, dst in sorted(pairs, key=lambda p: -len(p[1])):
        if src in table:
            continue
        table[src] = dst
        k = re.escape(src)
        if kind == "word":
            # letters only: needs_robin and JSON "\nRobin" count as words
            k = r"(?:(?<=\\[nrt])|(?<![A-Za-z0-9]))" + k + r"(?![A-Za-z0-9])"
        elif kind == "token":
            # a bare name (database, host): never part of syndex-overseer, syndex_chat or syndex.example.net
            k = r"(?<![\w.-])" + k + r"(?![\w-]|\.\w)"
        elif src[:1].isdigit():
            k = r"(?<![0-9.])" + k          # a.b.c. never inside 1a.b.c.
            if src[-1:].isdigit():
                k += r"(?![0-9])"           # a.b.c.1 never inside a.b.c.10
        alts.append(k)
    rx = re.compile("|".join(alts)) if alts else None
    return lambda s: rx.sub(lambda m: table[m.group(0)], s) if rx else s


def scrubber(rows):
    return _compile([(k, r, e) for k, r, e in rows])


def renderer(rows):
    return _compile([(k, e, r) for k, r, e in rows if k != "scrub"])


def is_text(b):
    return b"\0" not in b[:8192]


def render_tree():
    """Mirror the repo into .site-build/ with real values; site/ is linked in, not copied."""
    fix = renderer(load())
    os.makedirs(BUILD, exist_ok=True)
    seen = set()
    for d, dirs, files in os.walk(ROOT):
        rel = os.path.relpath(d, ROOT)
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not (rel == "." and x.startswith(".") and x != ".github")]
        for f in files:
            src = os.path.join(d, f)
            r = os.path.normpath(os.path.join(rel, f)); seen.add(r)
            dst = os.path.join(BUILD, r)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            b = open(src, "rb").read()
            if is_text(b):
                b = fix(b.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape")
            if not os.path.exists(dst) or open(dst, "rb").read() != b:
                open(dst, "wb").write(b)
            shutil.copymode(src, dst)
    for d, dirs, files in os.walk(BUILD):          # drop files deleted from the repo
        dirs[:] = [x for x in dirs if x not in ("site", ".secrets")]
        for f in files:
            r = os.path.relpath(os.path.join(d, f), BUILD)
            if r not in seen:
                os.unlink(os.path.join(d, f))
    for name, target in (("site", SITE), (".secrets", os.path.join(ROOT, ".secrets"))):   # linked, never copied
        link = os.path.join(BUILD, name)
        if not os.path.islink(link) and os.path.exists(target):
            os.symlink(target, link)


def scrub_into(src_dir, dst_dir):
    """Builders run rendered; copy what they wrote back into the repo with example values."""
    fix = scrubber(load())
    for f in os.listdir(src_dir):
        p = os.path.join(src_dir, f)
        if os.path.isfile(p):
            s = open(p, encoding="utf-8").read()
            open(os.path.join(dst_dir, f), "w", encoding="utf-8").write(fix(s))


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        sys.exit(__doc__)
    cmd, args = argv[0], argv[1:]
    if cmd != "check" and not os.path.exists(os.path.join(SITE, "values.tsv")):
        sys.exit(f"no {SITE}/values.tsv: clone the private site repo to site/ first (README: Site data)")
    if cmd == "run":
        render_tree()
        prog = os.path.relpath(os.path.abspath(args[0]), ROOT) if os.path.exists(args[0]) else args[0]
        target = os.path.join(BUILD, prog) if os.path.exists(os.path.join(BUILD, prog)) else prog
        env = dict(os.environ, SYNDEX_RENDERED="1", SYNDEX_ROOT=ROOT)
        os.chdir(BUILD)
        argv2 = [sys.executable, target] if target.endswith(".py") else [target]
        os.execvpe(argv2[0], argv2 + args[1:], env)
    if cmd == "scrub":
        fix = scrubber(load())
        for p in args:
            s = open(p, encoding="utf-8", errors="surrogateescape").read()
            t = fix(s)
            if t != s:
                open(p, "w", encoding="utf-8", errors="surrogateescape").write(t)
        return
    if cmd == "check":
        if not os.path.exists(os.path.join(SITE, "values.tsv")):
            sys.exit("site/values.tsv missing: nothing to check against (clone the site repo, README: Site data)")
        staged = args[:1] == ["--staged"]
        if staged:
            args = args[1:]
        rows = load()
        fix = scrubber(rows)
        files = subprocess.run(["git", "ls-files", "-z", "--", *args], cwd=ROOT, capture_output=True).stdout.split(b"\0")
        bad = 0
        for f in filter(None, files):
            p = os.path.join(ROOT, f.decode())
            if staged:
                b = subprocess.check_output(["git", "show", ":" + f.decode()], cwd=ROOT)
            else:
                if not os.path.isfile(p):
                    continue
                with open(p, "rb") as source:
                    b = source.read()
            if not is_text(b):
                continue
            s = b.decode("utf-8", "surrogateescape")
            if fix(s) != s:
                for n, line in enumerate(s.splitlines(), 1):
                    if fix(line) != line:
                        print(f"{f.decode()}:{n}: real site value"); bad += 1; break
        sys.exit(1 if bad else 0)
    sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
