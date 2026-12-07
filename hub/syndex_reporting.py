"""Bounded configuration diagnostics shared by the Reporting Client and hub."""

import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import threading
import time
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.9/3.10 Reporting Clients can still discover YAML.
    tomllib = None


MAX_FILES = 256
MAX_MANUAL_FILES = 32
MAX_ASSOCIATIONS = 1024
MAX_CHECK_FILES = 4
MAX_SCOPE_FILES = 12
MAX_SOURCE = 128 * 1024
MAX_FIELDS = 40
MAX_BODY = 512 * 1024
MASK = "***"
FILE_ID = re.compile(r"[a-f0-9]{24}")
PATH = re.compile(r"/[A-Za-z0-9_./@-]{1,239}")
SCOPE = re.compile(r"(?:service|route):[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
ROOTS = ("/etc/", "/srv/", "/opt/", "/var/lib/", "/root/compose/")
SUFFIXES = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".service", ".socket"}
PRIVATE = re.compile(r"secret|credentials?|tokens?|password|passwd|vault|private|shadow|\.env|\.ssh|\.gnupg|"
                     r"^auth(?:[._-]|$)|\.git|htpasswd|id_rsa|id_ed25519", re.I)
AUTOMATIC_PRIVATE = re.compile(r"(?:^|[._-])(?:acme|registration|signing[-_.]?key|session)(?:[._-]|$)", re.I)
AUTOMATIC_DENIED_ROOTS = {"dev", "proc", "sys", "run", "tmp"}
BOOL_FIELDS = {"enabled", "debug", "tls_enabled", "ssl_enabled", "readonly", "read_only", "compression", "ipv6",
               "verify_tls", "keepalive", "healthcheck_enabled", "proxy_protocol", "daemon"}
NUMBER_FIELDS = {"port", "listen_port", "http_port", "https_port", "bind_port", "timeout", "timeout_sec",
                 "connect_timeout", "read_timeout", "write_timeout", "request_timeout", "interval",
                 "interval_sec", "retries", "max_retries", "workers", "threads", "max_connections",
                 "max_clients", "listen_backlog", "max_body_size", "client_max_body_size",
                 "keepalive_timeout", "start_period", "restart_delay", "restart_sec", "timeout_start_sec",
                 "timeout_stop_sec", "start_limit_interval_sec", "start_limit_burst"}
ENUM_FIELDS = {
    "protocol": {"http", "https", "tcp", "udp", "tls", "unix", "h2", "h2c"},
    "scheme": {"http", "https", "tcp", "tls"},
    "log_level": {"trace", "debug", "info", "notice", "warn", "warning", "error", "fatal", "critical", "off"},
    "restart": {"always", "unless-stopped", "on-failure", "on-success", "on-abnormal", "on-abort", "on-watchdog", "no"},
}
TRAEFIK_FIELDS = {"router", "service", "rule", "entry_points", "tls", "url"}
FIELDS = tuple(sorted(BOOL_FIELDS | NUMBER_FIELDS | ENUM_FIELDS.keys() | TRAEFIK_FIELDS))
NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.[0-9]{1,3})?(?:ms|s|m|h|k|mib|mb|gib|gb)?")
ASSIGNMENT = re.compile(r"""^\s*(?:-\s+)?([A-Za-z_][\w.-]{0,80})(?:\s*[:=]\s*|\s+)(.*?)\s*;?\s*$""")
UNSAFE_ANCESTRY = re.compile(r"secret|credential|token|password|passwd|private|auth|environment|cookie|header|"
                             r"api[-_. ]?key|access[-_. ]?key|signing[-_. ]?key|connection[-_. ]?string", re.I)
TRAEFIK_LINE = re.compile(r"^( *)(- +)?([A-Za-z0-9_.-]+):(?:[ \t]+(.*)|[ \t]*)$")
TRAEFIK_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}"
TRAEFIK_REFERENCE = TRAEFIK_NAME + rf"(?:@{TRAEFIK_NAME})?"
HOST_RULE = r"Host(?:SNI)?\(`[A-Za-z0-9][A-Za-z0-9.-]*`\)"
TRAEFIK_VALUES = {
    "router": re.compile(TRAEFIK_NAME),
    "service": re.compile(TRAEFIK_REFERENCE),
    "entry_points": re.compile(rf"{TRAEFIK_NAME}(?:, {TRAEFIK_NAME})*"),
    "rule": re.compile(rf"{HOST_RULE}(?:\s*(?:\|\||&&)\s*{HOST_RULE})*"),
    "url": re.compile(r"https?://(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?/?"),
    "tls": re.compile(r"true|false"),
}


def allowed_path(path, *, directory=False, automatic=False):
    if not isinstance(path, str) or not PATH.fullmatch(path):
        return False
    if not automatic and not path.startswith(ROOTS):
        return False
    parts = path.split("/")[1:]
    if automatic and (parts[0] in AUTOMATIC_DENIED_ROOTS or any(
        AUTOMATIC_PRIVATE.search(part) for part in parts
    )):
        return False
    if any(not part or part.startswith(".") or part == "syndex-resource-probe" or PRIVATE.search(part) for part in parts):
        return False
    return directory or Path(path).suffix.lower() in SUFFIXES


def open_path(path, *, directory=False):
    """Open only real directories and regular files, including across concurrent path changes."""
    flags = os.O_RDONLY | os.O_NOFOLLOW
    parent = os.open("/", flags | os.O_DIRECTORY)
    parts = path.split("/")[1:]
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.open(parts[-1], flags | (os.O_DIRECTORY if directory else os.O_NONBLOCK), dir_fd=parent)
    finally:
        os.close(parent)


def read_regular(path, limit, *, policy=False):
    fd = open_path(path)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (policy and (info.st_uid != 0 or info.st_mode & 0o022))):
            raise ValueError("not a permitted configuration file")
        with os.fdopen(fd, "rb", closefd=False) as file:
            raw = file.read(limit + 1)
    finally:
        os.close(fd)
    if len(raw) > limit:
        raise ValueError("file exceeds the reporting limit")
    return raw.decode("utf-8")


def file_id(path):
    return hashlib.sha256(path.encode()).hexdigest()[:24]


def directory_files(path, *, automatic=False):
    try:
        fd = open_path(path, directory=True)
        try:
            with os.scandir(fd) as entries:
                paths = []
                for index, entry in enumerate(entries):
                    if index >= 1024:
                        break
                    candidate = f"{path}/{entry.name}"
                    if allowed_path(candidate, automatic=automatic) and entry.is_file(follow_symlinks=False):
                        paths.append(candidate)
                return sorted(paths)
        finally:
            os.close(fd)
    except OSError:
        return []


YAML_KEY = re.compile(r"""^( *)(?:([A-Za-z0-9_.-]+)|['"]([A-Za-z0-9_.-]+)['"]):\s*(?:\{\s*\}\s*)?(?:#.*)?$""")


def traefik_routers(path):
    """Extract names from file-provider router mappings without exporting rules or values."""
    try:
        raw = read_regular(path, MAX_SOURCE)
        if path.lower().endswith(".toml"):
            if tomllib is None:
                return set()
            data = tomllib.loads(raw)
            return {name for protocol in ("http", "tcp", "udp")
                    for name in data.get(protocol, {}).get("routers", {})}
    except (OSError, ValueError, RecursionError, AttributeError, TypeError):
        return set()
    names = set()
    stack = []
    for line in raw.splitlines()[:4096]:
        if line.startswith("---") or line.startswith("..."):
            stack.clear()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        while stack and stack[-1][0] >= indent:
            stack.pop()
        match = YAML_KEY.fullmatch(line)
        key = (match[2] or match[3]) if match else None
        if key and len(stack) == 2 and stack[0][1] in ("http", "tcp", "udp") and stack[1][1] == "routers":
            names.add(key)
        stack.append((indent, key))
    return names


def discover_catalogue(policy_path, mounts):
    """Return file candidates and direct CI associations from a root-owned policy."""
    policy = json.loads(read_regular(str(policy_path), 16_384, policy=True))
    if not isinstance(policy, dict) or set(policy) - {"files", "directories", "service_roots", "traefik_directories"}:
        raise ValueError("invalid reporting policy")
    files = policy.get("files", [])
    directories = policy.get("directories", [])
    if (not isinstance(files, list) or not isinstance(directories, list)
            or len(files) > MAX_MANUAL_FILES or len(directories) > 8
            or any(not allowed_path(path) for path in files)
            or any(not allowed_path(path, directory=True) for path in directories)):
        raise ValueError("invalid reporting paths")
    paths = dict.fromkeys(files)
    for path in directories:
        for candidate in directory_files(path):
            if len(paths) >= MAX_MANUAL_FILES:
                break
            paths[candidate] = None
    roots = policy.get("service_roots", [])
    route_dirs = policy.get("traefik_directories", [])
    for dirs in (roots, route_dirs):
        if (not isinstance(dirs, list) or len(dirs) > 8
                or any(not allowed_path(path, directory=True, automatic=True) for path in dirs)):
            raise ValueError("invalid automatic reporting directories")
    scopes = {}

    def associate(path, scope):
        if not SCOPE.fullmatch(scope) or (len(paths) >= MAX_FILES and path not in paths):
            return
        if scope not in scopes and len(scopes) >= MAX_ASSOCIATIONS:
            return
        ids = scopes.setdefault(scope, set())
        if len(ids) < MAX_SCOPE_FILES:
            paths[path] = None
            ids.add(file_id(path))

    for directory in route_dirs:
        for path in directory_files(directory, automatic=True):
            if Path(path).suffix.lower() in {".yaml", ".yml", ".toml"}:
                for name in sorted(traefik_routers(path)):
                    associate(path, "route:" + name)
    if roots:
        for name, sources in sorted(mounts().items()):
            for source in sorted(set(sources)):
                if not allowed_path(source, directory=True, automatic=True) or not any(
                    source == root or source.startswith(root + "/") for root in roots
                ):
                    continue
                # Bind sources can be files or directories. Directory scans are shallow.
                for path in directory_files(source, automatic=True):
                    associate(path, "service:" + name)
                if allowed_path(source, automatic=True):
                    try:
                        fd = open_path(source)
                        try:
                            info = os.fstat(fd)
                            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                                associate(source, "service:" + name)
                        finally:
                            os.close(fd)
                    except OSError:
                        continue
    return {file_id(path): path for path in sorted(paths)}, {scope: sorted(ids) for scope, ids in scopes.items()}


def discover(policy_path):
    """List candidates from the explicit reporting policy."""
    return discover_catalogue(policy_path, dict)[0]


def field_name(value):
    if not isinstance(value, str) or UNSAFE_ANCESTRY.search(value):
        return ""
    leaf = value.rsplit(".", 1)[-1]
    return re.sub(r"(?<=[a-z])(?=[A-Z])", "_", leaf).lower().replace("-", "_")


def safe_value(field, value):
    if type(value) not in (str, bool, int, float):
        return MASK
    scalar = str(value).strip()
    if field in TRAEFIK_VALUES:
        return scalar if len(scalar) <= 256 and TRAEFIK_VALUES[field].fullmatch(scalar) else MASK
    scalar = scalar.lower()
    if field in BOOL_FIELDS and scalar in ("true", "false", "on", "off", "yes", "no", "0", "1"):
        return "true" if scalar in ("true", "on", "yes", "1") else "false"
    if field in NUMBER_FIELDS and NUMBER.fullmatch(scalar):
        if field.endswith("port") and (not scalar.isdigit() or not 1 <= int(scalar) <= 65535):
            return MASK
        return scalar
    if scalar in ENUM_FIELDS.get(field, ()):
        return scalar
    return MASK


def traefik_yaml(raw, redact):
    """Project block-style Traefik routing fields, without forwarding arbitrary YAML."""
    rows = []
    stack = []
    omitted = False

    def add(field, value):
        if len(rows) < MAX_FIELDS - 1:
            rows.append([field, MASK if field in redact else safe_value(field, value)])

    for line in raw.splitlines()[:4096]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        block_entry = stripped.startswith("- ") and stack and stack[-1][1] == "entryPoints"
        while stack and (stack[-1][0] > indent or (stack[-1][0] == indent and not block_entry)):
            stack.pop()
        parents = tuple(key for _, key in stack)
        if block_entry and len(parents) == 4:
            add("entry_points", stripped[2:].split(" #", 1)[0].strip().strip("\"'"))
            continue
        match = TRAEFIK_LINE.fullmatch(line)
        if not match:
            omitted = True
            stack.append((indent, None))
            continue
        _, sequence, key, value = match.groups()
        value = (value or "").split(" #", 1)[0].strip().strip("\"'")
        if not parents and key in ("http", "tcp", "udp") and not value:
            stack.append((indent, key))
        elif len(parents) == 1 and parents[0] in ("http", "tcp", "udp") and key in ("routers", "services") and not value:
            stack.append((indent, key))
        elif len(parents) == 2 and parents[1] in ("routers", "services") and not value:
            add("router" if parents[1] == "routers" else "service", key)
            stack.append((indent, key))
        elif len(parents) == 3 and parents[1] == "routers" and key in ("rule", "service", "tls", "entryPoints"):
            if key == "entryPoints" and value.startswith("[") and value.endswith("]"):
                add("entry_points", ", ".join(part.strip().strip("\"'") for part in value[1:-1].split(",")))
            elif key == "entryPoints" and not value:
                stack.append((indent, key))
            elif key == "tls":
                add("tls", "true" if value in ("", "{}") else value)
                if not value:
                    stack.append((indent, None))
            else:
                add(key, value)
        elif (len(parents) == 3 and parents[1] == "services" and key == "loadBalancer"
              or len(parents) == 4 and parents[-1] == "loadBalancer" and key == "servers") and not value:
            stack.append((indent, key))
        elif parents[3:] == ("loadBalancer", "servers") and sequence and key == "url":
            add("url", value)
        else:
            omitted = True
            stack.append((indent, None))
    if omitted:
        rows.append(["redacted", MASK])
    return rows


def project(path, raw, redactions):
    """Extract typed diagnostics and supported Traefik routing fields."""
    suffix = Path(path).suffix.lower()
    if suffix in (".yaml", ".yml") and re.search(r"(?m)^(?:http|tcp|udp):[ \t]*(?:#.*)?\n +routers:[ \t]*(?:#.*)?$", raw):
        return traefik_yaml(raw, redactions)
    rows = []
    omitted = False

    def add(key, value):
        nonlocal omitted
        field = field_name(key)
        if field in FIELDS and field not in TRAEFIK_FIELDS and len(rows) < MAX_FIELDS - 1:
            rows.append([field, MASK if field in redactions else safe_value(field, value)])
        elif type(value) in (str, bool, int, float):
            omitted = True

    def visit(value, depth=0):
        nonlocal omitted
        if depth > 12 or len(rows) >= MAX_FIELDS - 1:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                if UNSAFE_ANCESTRY.search(key):
                    omitted = True
                    continue
                add(key, child)
                visit(child, depth + 1)
        elif isinstance(value, list):
            for child in value[:256]:
                visit(child, depth + 1)

    if suffix == ".json":
        visit(json.loads(raw))
    else:
        # A conservative scalar projection for YAML, TOML, INI, and key/value .conf files.
        # Skip nested secret blocks, including YAML sequences, and multiline literals.
        blocked_indent = None
        unsafe_section = False
        literal = None
        for line in raw.splitlines()[:4096]:
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            indent = len(line) - len(line.lstrip())
            if literal:
                marker, start = literal
                if marker:
                    if marker in stripped:
                        literal = None
                    continue
                if indent > start:
                    continue
                literal = None
            if stripped.startswith("[") and stripped.endswith("]"):
                unsafe_section = bool(UNSAFE_ANCESTRY.search(stripped))
                omitted |= unsafe_section
                blocked_indent = None
                continue
            if blocked_indent is not None:
                if indent > blocked_indent or (indent == blocked_indent and stripped.startswith("- ")):
                    continue
                blocked_indent = None
            match = ASSIGNMENT.fullmatch(line)
            if not match or unsafe_section:
                continue
            key, value = match.groups()
            marker = value[:3]
            if marker in ('"""', "'''") and marker not in value[3:]:
                literal = (marker, indent)
            elif value.startswith(("|", ">")):
                literal = ("", indent)
            if UNSAFE_ANCESTRY.search(key):
                blocked_indent = indent
                omitted = True
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            add(key, value)
    if omitted:
        rows.append(["redacted", MASK])
    return rows


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def collect_changes(candidates, plan):
    reports = {}
    for item in plan[:MAX_FILES]:
        if not isinstance(item, dict):
            continue
        ref = item.get("id")
        path = candidates.get(ref) if isinstance(ref, str) else None
        if not path:
            continue
        redactions = normalize_redactions(item.get("redact"))
        try:
            rows = project(path, read_regular(path, MAX_SOURCE), redactions)
            report = {"state": "ok", "fields": rows}
        except OSError as error:
            report = {"state": "missing" if error.errno == errno.ENOENT else "unavailable", "fields": []}
        except (ValueError, RecursionError):
            report = {"state": "unsupported", "fields": []}
        if fingerprint(report) != item.get("digest"):
            reports[ref] = report
    return reports


def normalize_redactions(fields):
    if not isinstance(fields, list) or len(fields) > len(FIELDS) or any(
        not isinstance(field, str) or field not in FIELDS for field in fields
    ):
        raise ValueError("invalid redaction fields")
    return sorted(set(fields))


def valid_report(report, redact):
    if not isinstance(report, dict) or set(report) != {"state", "fields"}:
        return False
    state, rows = report["state"], report["fields"]
    if state not in ("ok", "missing", "unavailable", "unsupported") or not isinstance(rows, list) or len(rows) > MAX_FIELDS:
        return False
    if state != "ok":
        return not rows
    return all(isinstance(row, list) and len(row) == 2 and isinstance(row[0], str) and isinstance(row[1], str)
               and (row == ["redacted", MASK] or (row[0] in FIELDS and
                    (row[1] == MASK or (row[0] not in redact and safe_value(row[0], row[1]) == row[1]))))
               for row in rows)


class ReportingStore:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def load(self):
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"clients": {}, "checks": {}}

    def save(self, data):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".reporting-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(data, file, separators=(",", ":"))
            os.replace(tmp, self.path)
        finally:
            Path(tmp).unlink(missing_ok=True)

    def bindings(self, agent):
        return {key: value["entity"] for key, value in self.load()["checks"].items() if value["client"] == agent}

    def plan(self, data, agent, catalog, active=None, associations=None):
        if associations is None:
            associations = data["clients"].get(agent, {}).get("associations", {})
        by_file = {ref: set() for ids in associations.values() for ref in ids if ref in catalog}
        for check_id, check in data["checks"].items():
            if check["client"] != agent or (active is not None and check_id not in active):
                continue
            for ref, redactions in check["files"].items():
                if ref in catalog:
                    by_file.setdefault(ref, set()).update(redactions)
        return {ref: sorted(fields) for ref, fields in sorted(by_file.items())}

    def exchange(self, agent, body, active):
        if not isinstance(body, dict):
            raise ValueError("invalid reporting request")
        catalog = body.get("candidates")
        updates = body.get("reports", {})
        associations = body.get("associations", {})
        if (not isinstance(catalog, dict) or len(catalog) > MAX_FILES or not isinstance(updates, dict)
                or len(updates) > MAX_FILES
                or not isinstance(associations, dict) or len(associations) > MAX_ASSOCIATIONS
                or any(not SCOPE.fullmatch(scope) or not isinstance(ids, list) or not ids
                       or len(ids) > MAX_SCOPE_FILES or any(not isinstance(ref, str) or ref not in catalog for ref in ids)
                       for scope, ids in associations.items())):
            raise ValueError("invalid reporting catalogue")
        auto_refs = {ref for ids in associations.values() for ref in ids}
        for ref, path in catalog.items():
            if not allowed_path(path, automatic=ref in auto_refs) or ref != file_id(path):
                raise ValueError("invalid path for its reporting scope")
        with self.lock:
            data = self.load()
            client = data["clients"].setdefault(agent, {"candidates": {}, "reports": {}})
            before = fingerprint(client)
            plan = self.plan(data, agent, catalog, active, associations)
            if any(ref not in plan or not valid_report(report, plan[ref]) for ref, report in updates.items()):
                raise ValueError("report violates the current selection or redaction")
            client["candidates"] = catalog
            if associations or "associations" in client:
                client["associations"] = associations
            reports = client["reports"]
            for ref in list(reports):
                if ref not in plan or not valid_report(reports[ref]["report"], plan[ref]):
                    del reports[ref]
            for ref, report in updates.items():
                digest = fingerprint(report)
                if reports.get(ref, {}).get("digest") != digest:
                    reports[ref] = {"digest": digest, "report": report, "changed_at": int(time.time())}
            if fingerprint(client) != before:
                self.save(data)
            return {"files": [{"id": ref, "redact": redact, "digest": reports.get(ref, {}).get("digest")}
                              for ref, redact in plan.items()]}

    def configure(self, check, entity, client, selections, revision):
        with self.lock:
            data = self.load()
            previous = data["checks"].get(check, {})
            if revision != fingerprint(previous):
                return False
            if len(data["checks"]) >= 512 and check not in data["checks"] and selections:
                raise ValueError("reporting check limit reached")
            available = data["clients"].get(client, {}).get("candidates", {})
            if set(selections) - available.keys():
                raise ValueError("selected file is no longer available")
            if selections:
                data["checks"][check] = {"entity": entity, "client": client, "files": selections}
            else:
                data["checks"].pop(check, None)
            for agent in {client, previous.get("client")} & data["clients"].keys():
                state = data["clients"][agent]
                plan = self.plan(data, agent, state["candidates"])
                for ref, entry in list(state["reports"].items()):
                    if ref not in plan or not valid_report(entry["report"], plan[ref]):
                        del state["reports"][ref]
            self.save(data)
            return True

    def details(self, check, agent):
        data = self.load()
        client = data["clients"].get(agent, {})
        selection = data["checks"].get(check, {})
        catalogue = client.get("candidates", {})
        selected = selection.get("files", {}) if selection.get("client") == agent else {}
        return {"revision": fingerprint(selection), "candidates": [
            {"id": ref, "path": path, "selected": ref in selected, "redact": selected.get(ref, []),
             "snapshot": client.get("reports", {}).get(ref) if ref in selected else None}
            for ref, path in catalogue.items()
        ]}

    def selected_files(self, entity, checks):
        data = self.load()
        for check in checks:
            selection = data["checks"].get(check["id"], {})
            client = data["clients"].get(check["client"], {})
            catalogue = client.get("candidates", {})
            reports = client.get("reports", {})
            files = []
            if selection.get("entity") == entity and selection.get("client") == check["client"]:
                files = [{"path": catalogue[ref], "snapshot": reports.get(ref)}
                         for ref in selection["files"] if ref in catalogue]
            yield {**check, "files": sorted(files, key=lambda item: item["path"])}

    def discovered_files(self, agent, scope):
        client = self.load()["clients"].get(agent, {})
        catalogue = client.get("candidates", {})
        reports = client.get("reports", {})
        refs = client.get("associations", {}).get(scope, ())
        return sorted(
            ({"id": ref, "path": catalogue[ref], "snapshot": reports.get(ref)} for ref in refs if ref in catalogue),
            key=lambda item: item["path"],
        )
