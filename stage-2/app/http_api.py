"""HTTP API for the stage-1 exposure service.

Every request holds one process-wide lock for its whole decision. Check order
is the spec's: token, permission, path ids, body and idempotency key, repeated
key, stale day, then the state the request needs. Anything decided after the
repeated-key check is journaled before the response is sent.
"""
from __future__ import annotations

import json
import re
import threading
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app.domain import IDENT, State, _package_rows, body_digest, is_int, valid_windows
from app.versions import is_ecosystem, is_version, key as version_key

SNAPSHOT_EVERY = 500
MAX_BODY = 32 * 1024 * 1024
IMPORT_BODY = 512 * 1024 * 1024
_ID = r"[A-Za-z0-9_.:-]{1,64}"

_HEALTH = {"status": "ok"}


class Caller:
    """An authenticated caller. `scope` is the idempotency scope and survives rotation."""

    __slots__ = ("scope", "kind", "team_id")

    def __init__(self, scope: str, kind: str, team_id: str | None):
        self.scope = scope
        self.kind = kind
        self.team_id = team_id


def _fail(status: int, code: str, message: str):
    return status, {"error": {"code": code, "message": message}}


_INVALID = _fail(422, "validation_failed", "The request is invalid.")
_UNAUTHENTICATED = _fail(401, "unauthenticated", "The token is missing or unknown.")
_FORBIDDEN = _fail(403, "forbidden", "The caller cannot make this request.")
_NOT_FOUND = _fail(404, "not_found", "That id was not found.")


def _is_name(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", value) is not None


def _is_id(value) -> bool:
    return isinstance(value, str) and IDENT.fullmatch(value) is not None


def _ecosystem(body: dict):
    """Missing ecosystem is plain. A present non-ecosystem is invalid."""
    if "ecosystem" not in body:
        return "plain"
    value = body["ecosystem"]
    if not is_ecosystem(value):
        return None
    return value


def _valid_version(value, ecosystem: str = "plain") -> bool:
    return isinstance(value, str) and is_version(value, ecosystem)


def _valid_range(item, ecosystem: str = "plain") -> bool:
    if not isinstance(item, dict) or set(item) != {"introduced", "fixed"}:
        return False
    introduced = item["introduced"]
    fixed = item["fixed"]
    if introduced is not None and not _valid_version(introduced, ecosystem):
        return False
    if fixed is not None and not _valid_version(fixed, ecosystem):
        return False
    if introduced is not None and fixed is not None:
        if version_key(introduced, ecosystem) >= version_key(fixed, ecosystem):
            return False
    return True


def _named_version(body: dict, *required: str) -> bool:
    """A package version document. `ecosystem` is optional and defaults to plain."""
    allowed = {"ecosystem", *required}
    if set(body) - allowed or not set(required) <= set(body):
        return False
    ecosystem = _ecosystem(body)
    if ecosystem is None or not _is_name(body["package"]) or not _valid_version(body["version"], ecosystem):
        return False
    return True


def _release_ok(body: dict) -> bool:
    return _named_version(body, "package", "version", "day") and is_int(body["day"], 0)


def _advisory_ok(body: dict) -> bool:
    allowed = {
        "advisory_id", "package", "ranges", "severity", "likelihood", "day", "ecosystem",
    }
    required = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
    if set(body) - allowed or not required <= set(body):
        return False
    ecosystem = _ecosystem(body)
    ranges = body["ranges"]
    return (
        ecosystem is not None
        and _is_id(body["advisory_id"])
        and _is_name(body["package"])
        and isinstance(ranges, list)
        and 1 <= len(ranges) <= 10
        and all(_valid_range(item, ecosystem) for item in ranges)
        and is_int(body["severity"], 0, 100)
        and is_int(body["likelihood"], 0, 1000)
        and is_int(body["day"], 0)
    )


def _scan_ok(body: dict) -> bool:
    if set(body) != {"day", "packages"} or not is_int(body["day"], 0):
        return False
    packages = body["packages"]
    if not isinstance(packages, list):
        return False
    seen = set()
    for item in packages:
        if not isinstance(item, dict):
            return False
        allowed = {"package", "version", "ecosystem"}
        if set(item) - allowed or not {"package", "version"} <= set(item):
            return False
        ecosystem = _ecosystem(item)
        name = item["package"]
        identity = (ecosystem, name)
        if (
            ecosystem is None
            or not _is_name(name)
            or not _valid_version(item["version"], ecosystem)
            or identity in seen
        ):
            return False
        seen.add(identity)
    return True


def _yank_ok(body: dict) -> bool:
    return _release_ok(body)


def _freeze_ok(body: dict) -> bool:
    if set(body) != {"deployment_id", "from", "until", "day"}:
        return False
    if not _is_id(body["deployment_id"]) or not is_int(body["day"], 0):
        return False
    start, end = body["from"], body["until"]
    return is_int(start, body["day"]) and is_int(end, start)


def _change_ok(body: dict) -> bool:
    if set(body) - {"day", "criticality", "windows"} or "day" not in body:
        return False
    if "criticality" not in body and "windows" not in body:
        return False
    if not is_int(body["day"], 0):
        return False
    if "criticality" in body and not is_int(body["criticality"], 1, 5):
        return False
    if "windows" in body and not valid_windows(body["windows"]):
        return False
    return True


def _token_ok(body: dict) -> bool:
    if set(body) - {"day", "token", "role", "team_id"}:
        return False
    if "day" not in body or "token" not in body:
        return False
    has_role = "role" in body
    has_team = "team_id" in body
    if has_role == has_team:
        return False
    token = body["token"]
    if not is_int(body["day"], 0) or not isinstance(token, str) or token == "":
        return False
    if has_role and body["role"] not in ("feed", "scanner"):
        return False
    if has_team and not _is_id(body["team_id"]):
        return False
    return True


def _plan_ok(body: dict) -> bool:
    return (
        set(body) == {"day", "slots"}
        and is_int(body["day"], 0)
        and is_int(body["slots"], 0, 1000)
    )


def _exploited_ok(body: dict) -> bool:
    return set(body) == {"day"} and is_int(body["day"], 0)


class Service:
    """State, store, and the one lock that serializes requests."""

    def __init__(self, state: State, store, since: int = 0):
        self.state = state
        self.store = store
        self.since = since
        self.lock = threading.RLock()

    def compact(self) -> None:
        """Fold a full journal into a snapshot. Safe to call more than once."""
        if self.since >= SNAPSHOT_EVERY:
            self.store.snapshot(self.state.to_dict())
            self.since = 0

    def handle(self, method: str, path: str, query: str, headers: dict, raw: bytes):
        """Answer one request. `path` is decoded and has no query string."""
        with self.lock:
            self.compact()
            return self._route(method, path, query, headers, raw)

    def _route(self, method, path, query, headers, raw):
        if method == "GET" and path == "/health":
            return 200, dict(_HEALTH)
        if method == "GET" and path == "/dashboard":
            return _dashboard()
        if path.startswith("/_test/"):
            return self._test(method, path, raw)
        caller = self._caller(headers)
        if caller is None:
            return _UNAUTHENTICATED
        matched = _match(method, path)
        if matched is None:
            return _NOT_FOUND
        name, arg = matched
        if not _allowed(name, caller.kind):
            return _FORBIDDEN
        missing = self._missing_path_id(name, arg, caller)
        if missing is not None:
            return missing
        if name == "deployment":
            return 200, {"deployment": self.state.deployment_view(arg)}
        if name == "advisory":
            return 200, {"advisory": self.state.advisory_view(arg)}
        if name == "summary":
            return 200, self.state.summary()
        if name == "exposures":
            return self._exposures(query, caller)
        validators = {
            "releases": _release_ok,
            "advisories": _advisory_ok,
            "exploited": _exploited_ok,
            "scans": _scan_ok,
            "changes": _change_ok,
            "tokens": _token_ok,
            "plans": _plan_ok,
            "yanks": _yank_ok,
            "freezes": _freeze_ok,
        }
        return self._mutate(caller, path, raw, headers, validators[name], name, arg)

    def _test(self, method, path, raw):
        if method == "POST" and path == "/_test/reset":
            return self._reset(raw)
        if method == "GET" and path == "/_test/export":
            return 200, self.store.encode_export_bytes(self.state.to_dict())
        if method == "POST" and path == "/_test/import":
            return self._import(raw)
        return _NOT_FOUND

    def _reset(self, raw):
        body, error = self._object(raw)
        if error is not None:
            return error
        try:
            replacement = State.from_reset(body)
        except ValueError:
            return _INVALID
        self.store.snapshot(replacement.to_dict())
        self.state = replacement
        self.since = 0
        return 204, None

    def _import(self, raw):
        document, error = self._json(raw)
        if error is not None:
            return error
        try:
            loaded = self.store.decode_import(document)
        except ValueError:
            return _INVALID
        try:
            replacement = State.from_dict(loaded)
        except (TypeError, ValueError, KeyError):
            return _INVALID
        self.store.snapshot(replacement.to_dict())
        self.state = replacement
        self.since = 0
        return 204, None

    def _mutate(self, caller, path, raw, headers, valid, name, arg):
        body, error = self._object(raw)
        if error is not None:
            return error
        if not valid(body):
            return _INVALID
        key = _idempotency_key(headers)
        if key is None:
            return _INVALID
        replay = self._replay(caller.scope, key, path, body)
        if replay is not None:
            return replay
        stale = self._stale(caller, key, path, body, body["day"])
        if stale is not None:
            return stale
        return self._decide(caller, key, path, body, name, arg)

    def _decide(self, caller, key, path, body, name, arg):
        if name == "releases":
            return self._release(caller, key, path, body)
        if name == "advisories":
            return self._advisory(caller, key, path, body)
        if name == "exploited":
            return self._exploited(caller, key, path, body, arg)
        if name == "scans":
            return self._scan(caller, key, path, body, arg)
        if name == "changes":
            return self._change(caller, key, path, body, arg)
        if name == "tokens":
            return self._token(caller, key, path, body)
        if name == "yanks":
            return self._yank(caller, key, path, body)
        if name == "freezes":
            return self._freeze(caller, key, path, body)
        return self._plan(caller, key, path, body)

    def _release(self, caller, key, path, body):
        package = body["package"]
        version = body["version"]
        ecosystem = _ecosystem(body)
        if self.state.released(package, version, ecosystem):
            return self._refuse(
                caller, key, path, body, 409, "already_released",
                "That package version is already released.",
            )
        response = {"release": {
            "ecosystem": ecosystem, "package": package, "version": version, "day": body["day"],
        }}
        return self._accept(caller, key, path, body, 201, response, {
            "type": "release",
            "day": body["day"],
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
        })

    def _advisory(self, caller, key, path, body):
        advisory_id = body["advisory_id"]
        if advisory_id in self.state.advisories:
            return self._refuse(
                caller, key, path, body, 409, "already_exists",
                "That advisory already exists.",
            )
        ecosystem = _ecosystem(body)
        response = {"advisory": {
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": body["package"],
            "ranges": [
                {"introduced": item["introduced"], "fixed": item["fixed"]}
                for item in body["ranges"]
            ],
            "severity": body["severity"],
            "likelihood": body["likelihood"],
            "published_day": body["day"],
            "exploited_day": None,
        }}
        return self._accept(caller, key, path, body, 201, response, {
            "type": "advisory",
            "day": body["day"],
            "ecosystem": ecosystem,
            "advisory_id": advisory_id,
            "package": body["package"],
            "ranges": response["advisory"]["ranges"],
            "severity": body["severity"],
            "likelihood": body["likelihood"],
        })

    def _exploited(self, caller, key, path, body, advisory_id):
        advisory = self.state.advisories[advisory_id]
        if advisory["exploited_day"] is not None:
            return self._refuse(
                caller, key, path, body, 409, "already_exploited",
                "That advisory is already flagged exploited.",
            )
        view = self.state.advisory_view(advisory_id)
        view["exploited_day"] = body["day"]
        return self._accept(caller, key, path, body, 200, {"advisory": view}, {
            "type": "exploited",
            "day": body["day"],
            "advisory_id": advisory_id,
        })

    def _scan(self, caller, key, path, body, deployment_id):
        recorded = []
        for item in body["packages"]:
            ecosystem = _ecosystem(item)
            if not self.state.released(item["package"], item["version"], ecosystem):
                return self._refuse(
                    caller, key, path, body, 409, "unknown_release",
                    "That package version has not been released.",
                )
            recorded.append({
                "ecosystem": ecosystem,
                "package": item["package"],
                "version": item["version"],
            })
        current = self.state.deployments[deployment_id]
        mapping = {
            (item["ecosystem"], item["package"]): item["version"] for item in recorded
        }
        response = {"deployment": {
            "deployment_id": deployment_id,
            "team_id": current["team_id"],
            "criticality": current["criticality"],
            "windows": list(current["windows"]),
            "packages": _package_rows(mapping),
            "last_scan_day": body["day"],
        }}
        return self._accept(caller, key, path, body, 200, response, {
            "type": "scan",
            "day": body["day"],
            "deployment_id": deployment_id,
            "packages": recorded,
        })

    def _change(self, caller, key, path, body, deployment_id):
        current = self.state.deployment_view(deployment_id)
        criticality = body.get("criticality", current["criticality"])
        windows = body.get("windows", current["windows"])
        response = {"deployment": {
            **current,
            "criticality": criticality,
            "windows": list(windows),
        }}
        event = {
            "type": "change",
            "day": body["day"],
            "deployment_id": deployment_id,
        }
        if "criticality" in body:
            event["criticality"] = body["criticality"]
        if "windows" in body:
            event["windows"] = list(body["windows"])
        return self._accept(caller, key, path, body, 200, response, event)

    def _token(self, caller, key, path, body):
        if "role" in body:
            scope = body["role"]
            shown = {"role": body["role"], "day": body["day"]}
        else:
            team_id = body["team_id"]
            if not self.state.has_team(team_id):
                return self._refuse(
                    caller, key, path, body, 404, "not_found",
                    "That team was not found.",
                )
            scope = f"team:{team_id}"
            shown = {"team_id": team_id, "day": body["day"]}
        if self.state.token_taken(body["token"]):
            return self._refuse(
                caller, key, path, body, 409, "token_taken",
                "That token is already taken.",
            )
        return self._accept(caller, key, path, body, 200, {"token": shown}, {
            "type": "token",
            "day": body["day"],
            "caller": scope,
            "token": body["token"],
        })

    def _plan(self, caller, key, path, body):
        day = body["day"]
        slots = body["slots"]
        if day in self.state.plans:
            return self._refuse(
                caller, key, path, body, 409, "already_planned",
                "That day already has a plan.",
            )
        from app.planner import plan
        upgrades = [
            {
                "deployment_id": item["deployment_id"],
                "ecosystem": item.get("ecosystem", "plain"),
                "package": item["package"],
                "version": item["version"],
            }
            for item in plan(self.state, day, slots)
        ]
        response = {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}
        return self._accept(caller, key, path, body, 201, response, {
            "type": "plan",
            "day": day,
            "slots": slots,
            "upgrades": upgrades,
        })

    def _yank(self, caller, key, path, body):
        ecosystem = _ecosystem(body)
        stored = self.state.stored_release(body["package"], body["version"], ecosystem)
        if stored is None:
            return self._refuse(
                caller, key, path, body, 409, "unknown_release",
                "That package version has not been released.",
            )
        pkg = (ecosystem, body["package"])
        if stored in self.state.yanked.get(pkg, ()):
            return self._refuse(
                caller, key, path, body, 409, "already_yanked",
                "That release is already yanked.",
            )
        response = {"yank": {
            "ecosystem": ecosystem,
            "package": body["package"],
            "version": stored,
            "day": body["day"],
        }}
        return self._accept(caller, key, path, body, 200, response, {
            "type": "yank",
            "day": body["day"],
            "ecosystem": ecosystem,
            "package": body["package"],
            "version": stored,
        })

    def _freeze(self, caller, key, path, body):
        deployment = self.state.deployments.get(body["deployment_id"])
        if deployment is None or (
            caller.kind == "team" and deployment["team_id"] != caller.team_id
        ):
            return self._refuse(
                caller, key, path, body, 404, "not_found",
                "That deployment was not found.",
            )
        response = {"freeze": {
            "deployment_id": body["deployment_id"],
            "from": body["from"],
            "until": body["until"],
            "day": body["day"],
        }}
        return self._accept(caller, key, path, body, 201, response, {
            "type": "freeze",
            "day": body["day"],
            "deployment_id": body["deployment_id"],
            "from": body["from"],
            "until": body["until"],
        })

    def _exposures(self, query, caller):
        try:
            params = _query(query)
        except ValueError:
            return _INVALID
        limit = 100
        if "limit" in params:
            text = params["limit"]
            if not _decimal(text):
                return _INVALID
            limit = int(text)
            if not 1 <= limit <= 500:
                return _INVALID
        after = None
        if "after" in params:
            parts = params["after"].split("/")
            if len(parts) != 2 or any(IDENT.fullmatch(part) is None for part in parts):
                return _INVALID
            after = (parts[0], parts[1])
        ecosystem = params.get("ecosystem")
        if ecosystem is not None and not is_ecosystem(ecosystem):
            return _INVALID
        team_id = caller.team_id
        deployment_id = params.get("deployment_id")
        if deployment_id is not None:
            deployment = self.state.deployments.get(deployment_id)
            if deployment is None or (team_id is not None and deployment["team_id"] != team_id):
                return _NOT_FOUND
        rows = []
        for exposure in self.state.exposures.values():
            if deployment_id is not None and exposure["deployment_id"] != deployment_id:
                continue
            if ecosystem is not None and exposure["ecosystem"] != ecosystem:
                continue
            owner = self.state.deployments[exposure["deployment_id"]]["team_id"]
            if team_id is not None and owner != team_id:
                continue
            rows.append(self.state.exposure_view(exposure))
        rows.sort(key=lambda row: (row["deployment_id"], row["advisory_id"]))
        if after is not None:
            rows = [
                row for row in rows
                if (row["deployment_id"], row["advisory_id"]) > after
            ]
        return 200, {"exposures": rows[:limit], "has_more": len(rows) > limit}

    def _missing_path_id(self, name, arg, caller):
        if name in ("scans", "changes", "deployment"):
            deployment = self.state.deployments.get(arg)
            if deployment is None:
                return _NOT_FOUND
            if name == "deployment" and caller.kind == "team" and deployment["team_id"] != caller.team_id:
                return _NOT_FOUND
        if name in ("exploited", "advisory") and arg not in self.state.advisories:
            return _NOT_FOUND
        return None

    def _caller(self, headers):
        header = headers.get("authorization")
        if not isinstance(header, str):
            return None
        scheme, _sep, rest = header.strip().partition(" ")
        if scheme.lower() != "bearer" or rest.strip() == "":
            return None
        scope = self.state.caller_for(rest.strip())
        if scope is None:
            return None
        if scope.startswith("team:"):
            return Caller(scope, "team", scope[5:])
        return Caller(scope, scope, None)

    def _replay(self, scope, key, path, body):
        record = self.state.idempotency.get((scope, key))
        if record is None:
            return None
        if (
            record["path"] != path
            or record["method"] != "POST"
            or record["body"] != body_digest(body)
        ):
            return _fail(
                409, "idempotency_key_reuse",
                "That idempotency key was used for a different request.",
            )
        return record["status"], json.loads(record["response"])

    def _stale(self, caller, key, path, body, day):
        if day < self.state.highest_day:
            return self._refuse(
                caller, key, path, body, 409, "stale_time",
                "The day is earlier than the highest accepted day.",
            )
        return None

    def _refuse(self, caller, key, path, body, status, code, message):
        response = {"error": {"code": code, "message": message}}
        self._commit({
            "type": "refusal",
            "idem": _record(caller, key, path, body, status, response),
        })
        return status, response

    def _accept(self, caller, key, path, body, status, response, event):
        event["idem"] = _record(caller, key, path, body, status, response)
        self._commit(event)
        return status, response

    def _commit(self, event: dict) -> None:
        self.store.append(event)
        self.state.apply(event)
        self.since += 1
        self.compact()

    def _json(self, raw: bytes):
        if not raw:
            return None, _INVALID
        try:
            return json.loads(raw.decode("utf-8")), None
        except (ValueError, RecursionError):
            return None, _INVALID

    def _object(self, raw: bytes):
        value, error = self._json(raw)
        if error is not None:
            return None, error
        if not isinstance(value, dict):
            return None, _INVALID
        return value, None


def _record(caller, key, path, body, status, response) -> dict:
    return {
        "caller": caller.scope,
        "key": key,
        "method": "POST",
        "path": path,
        "body": body_digest(body),
        "status": status,
        "response": json.dumps(response, separators=(",", ":"), ensure_ascii=False),
    }


def _idempotency_key(headers):
    if "idempotency-key" not in headers:
        return None
    key = headers["idempotency-key"]
    if not isinstance(key, str):
        return None
    key = key.strip()
    if not 1 <= len(key) <= 200:
        return None
    return key


def _decimal(text: str) -> bool:
    """A base-10 integer with no sign and no leading zero, or `0` itself."""
    if not isinstance(text, str) or not text.isascii() or not text.isdecimal():
        return False
    return text == "0" or not text.startswith("0")


def _query(query: str) -> dict:
    if query == "":
        return {}
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True, separator="&")
    found = {}
    for name, value in pairs:
        if name not in {"deployment_id", "limit", "after", "ecosystem"} or name in found:
            raise ValueError(name)
        found[name] = value
    return found


_ROUTES = (
    ("POST", re.compile(r"/tokens\Z"), "tokens"),
    ("POST", re.compile(r"/releases\Z"), "releases"),
    ("POST", re.compile(r"/advisories\Z"), "advisories"),
    ("POST", re.compile(rf"/advisories/({_ID})/exploited\Z"), "exploited"),
    ("GET", re.compile(rf"/advisories/({_ID})\Z"), "advisory"),
    ("POST", re.compile(rf"/deployments/({_ID})/scans\Z"), "scans"),
    ("POST", re.compile(rf"/deployments/({_ID})/changes\Z"), "changes"),
    ("GET", re.compile(rf"/deployments/({_ID})\Z"), "deployment"),
    ("GET", re.compile(r"/exposures\Z"), "exposures"),
    ("POST", re.compile(r"/plans\Z"), "plans"),
    ("POST", re.compile(r"/yanks\Z"), "yanks"),
    ("POST", re.compile(r"/freezes\Z"), "freezes"),
    ("GET", re.compile(r"/summary\Z"), "summary"),
)

_PERMISSIONS = {
    "tokens": frozenset({"ops"}),
    "releases": frozenset({"feed"}),
    "advisories": frozenset({"feed"}),
    "exploited": frozenset({"feed"}),
    "advisory": frozenset({"ops"}),
    "scans": frozenset({"scanner"}),
    "changes": frozenset({"ops"}),
    "deployment": frozenset({"ops", "team"}),
    "exposures": frozenset({"ops", "team"}),
    "plans": frozenset({"ops"}),
    "yanks": frozenset({"feed"}),
    "freezes": frozenset({"ops", "team"}),
    "summary": frozenset({"ops"}),
}


def _match(method: str, path: str):
    for allowed, pattern, name in _ROUTES:
        if method != allowed:
            continue
        found = pattern.fullmatch(path)
        if found is None:
            continue
        return name, found.group(1) if found.groups() else None
    return None


def _allowed(name: str, kind: str) -> bool:
    return kind in _PERMISSIONS[name]


def _body_limit(method: str, path: str) -> int:
    """Import carries the whole exported fleet. Every other body stays small."""
    if method == "POST" and path == "/_test/import":
        return IMPORT_BODY
    return MAX_BODY


def _read_body(handler: BaseHTTPRequestHandler, limit: int):
    text = handler.headers.get("Content-Length")
    if text is None:
        return b""
    try:
        length = int(text)
    except ValueError:
        return None
    if length < 0 or length > limit:
        return None
    if length == 0:
        return b""
    return handler.rfile.read(length)


def _dashboard():
    """The operations page. NOVA owns the file; this route only serves it."""
    path = Path(__file__).with_name("dashboard.html")
    try:
        return 200, path.read_bytes()
    except OSError:
        return _NOT_FOUND


def _reply(handler: BaseHTTPRequestHandler, status: int, payload) -> None:
    if status == 204:
        body = b""
        content_type = None
    elif isinstance(payload, (bytes, bytearray)):
        body = bytes(payload)
        content_type = (
            "application/json" if payload[:1] == b"{" else "text/html; charset=utf-8"
        )
    else:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        content_type = "application/json"
    handler.send_response(status)
    if content_type is not None:
        handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    if body:
        handler.wfile.write(body)


def make_handler(service: Service):
    """A request handler bound to `service`."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self._dispatch()

        def do_POST(self):
            self._dispatch()

        def do_PUT(self):
            self._dispatch()

        def do_PATCH(self):
            self._dispatch()

        def do_DELETE(self):
            self._dispatch()

        def _dispatch(self):
            try:
                parts = urllib.parse.urlsplit(self.path)
                path = urllib.parse.unquote(parts.path)
                raw = _read_body(self, _body_limit(self.command, path))
                if raw is None:
                    _reply(self, *_INVALID)
                    return
                headers = {key.lower(): value for key, value in self.headers.items()}
                status, payload = service.handle(
                    self.command,
                    urllib.parse.unquote(parts.path),
                    parts.query,
                    headers,
                    raw,
                )
                _reply(self, status, payload)
            except Exception:
                traceback.print_exc()
                _reply(self, 500, {
                    "error": {
                        "code": "internal",
                        "message": "The service failed to handle the request.",
                    },
                })

        def log_message(self, fmt, *args):
            return

    return Handler


class ExposureServer(ThreadingHTTPServer):
    """Accept the spec's 50 in-flight clients. The default queue of 5 resets them."""

    request_queue_size = 128
    allow_reuse_address = True
    daemon_threads = True


def serve(service: Service, host: str, port: int) -> ThreadingHTTPServer:
    """A threaded server. One process lock inside `service` keeps requests linear."""
    return ExposureServer((host, port), make_handler(service))
