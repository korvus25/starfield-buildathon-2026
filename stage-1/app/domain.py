"""Domain state for the stage-1 exposure service.

`State` is the in-memory record the planner reads. `apply` folds one journal
event and is deterministic: a plan event already carries its upgrades.
"""
from __future__ import annotations

import hashlib
import json
import re

from app.versions import affected, is_version, key as version_key

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
IDENT = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

_RESET_FIELDS = frozenset({
    "teams", "deployments", "feed_token", "scanner_token", "ops_token",
})
_STATE_FIELDS = frozenset({
    "highest_day", "tokens", "deployments", "releases", "advisories",
    "exposures", "plans", "idempotency",
})


def is_int(value, low=None, high=None) -> bool:
    """True for an integer in range. JSON booleans are not integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    if low is not None and value < low:
        return False
    if high is not None and value > high:
        return False
    return True


def valid_windows(value) -> bool:
    """A non-empty list of distinct days 0..6, kept in the given order."""
    if not isinstance(value, list) or not value:
        return False
    seen = set()
    for item in value:
        if not is_int(item, 0, 6) or item in seen:
            return False
        seen.add(item)
    return True


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day set when an exposure opens. It never moves."""
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def _copy_range(item: dict) -> dict:
    return {"introduced": item["introduced"], "fixed": item["fixed"]}


def body_digest(body) -> dict:
    """SHA-256 of the parsed body. Key order does not change the digest."""
    encoded = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return {"sha256": hashlib.sha256(encoded).hexdigest()}


def _digest_ok(value) -> bool:
    """A body digest is only `{"sha256": "<64 lowercase hex>"}`."""
    if not isinstance(value, dict) or set(value) != {"sha256"}:
        return False
    digest = value["sha256"]
    return (
        isinstance(digest, str)
        and len(digest) == 64
        and all(character in "0123456789abcdef" for character in digest)
    )


def _response_text(value) -> str:
    """Keep compact JSON, or serialize a legacy response object."""
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            parsed = None
        if not isinstance(parsed, dict):
            raise ValueError("an idempotency response is not an object")
        return value
    if isinstance(value, dict):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    raise ValueError("an idempotency response is not an object")


def _stored_body(value) -> dict:
    """Keep a digest. A legacy record still holds the request, so hash it."""
    if _digest_ok(value):
        return {"sha256": value["sha256"]}
    if isinstance(value, dict):
        return body_digest(value)
    raise ValueError("an idempotency body is not a request or a digest")


def _normalize_idem(row: dict) -> dict:
    if not isinstance(row, dict) or set(row) != {
        "caller", "key", "method", "path", "body", "status", "response",
    }:
        raise ValueError("an idempotency row has the wrong fields")
    return {
        "caller": row["caller"],
        "key": row["key"],
        "method": row["method"],
        "path": row["path"],
        "body": _stored_body(row["body"]),
        "status": row["status"],
        "response": _response_text(row["response"]),
    }


class State:
    """Fleet, catalogue, open exposures, plans, tokens, and retry records."""

    def __init__(self):
        self.highest_day = 0
        self.tokens: dict[str, dict] = {}
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[str, list] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self.plans: dict[int, dict] = {}
        self.idempotency: dict[tuple[str, str], dict] = {}

    def caller_for(self, token: str):
        """Active caller scope (`feed`, `scanner`, `ops`, `team:<id>`), or None."""
        record = self.tokens.get(token)
        if record is None or not record["active"]:
            return None
        return record["caller"]

    def token_taken(self, token: str) -> bool:
        """True if any caller holds or has held `token`."""
        return token in self.tokens

    def has_team(self, team_id: str) -> bool:
        scope = f"team:{team_id}"
        return any(record["caller"] == scope for record in self.tokens.values())

    def released(self, package: str, version: str) -> bool:
        return version in self.releases.get(package, ())

    def deployment_view(self, deployment_id: str) -> dict:
        deployment = self.deployments[deployment_id]
        packages = [
            {"package": name, "version": deployment["packages"][name]}
            for name in sorted(deployment["packages"])
        ]
        return {
            "deployment_id": deployment["deployment_id"],
            "team_id": deployment["team_id"],
            "criticality": deployment["criticality"],
            "windows": list(deployment["windows"]),
            "packages": packages,
            "last_scan_day": deployment["last_scan_day"],
        }

    def advisory_view(self, advisory_id: str) -> dict:
        advisory = self.advisories[advisory_id]
        return {
            "advisory_id": advisory["advisory_id"],
            "package": advisory["package"],
            "ranges": [_copy_range(item) for item in advisory["ranges"]],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
        }

    def exposure_view(self, exposure: dict) -> dict:
        deployment = self.deployments[exposure["deployment_id"]]
        advisory = self.advisories[exposure["advisory_id"]]
        return {
            "deployment_id": exposure["deployment_id"],
            "advisory_id": exposure["advisory_id"],
            "package": exposure["package"],
            "version": deployment["packages"][exposure["package"]],
            "opened_day": exposure["opened_day"],
            "fix_by": exposure["fix_by"],
            "exploited": advisory["exploited_day"] is not None,
            "overdue": self.highest_day > exposure["fix_by"],
        }

    def summary(self) -> dict:
        """Fleet totals on the highest accepted day."""
        day = self.highest_day
        overdue = 0
        exploited_open = 0
        risk = 0
        for exposure in self.exposures.values():
            advisory = self.advisories[exposure["advisory_id"]]
            deployment = self.deployments[exposure["deployment_id"]]
            if advisory["exploited_day"] is not None:
                exploited_open += 1
            late = day > exposure["fix_by"]
            if late:
                overdue += 1
            factor = 10 if (
                advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
            ) else 1
            risk += deployment["criticality"] * advisory["severity"] * factor * (5 if late else 1)
        return {
            "day": day,
            "open_exposures": len(self.exposures),
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }

    def apply(self, event: dict) -> None:
        """Fold one event. Refusals remember the response and change nothing else."""
        kind = event["type"]
        if kind == "refusal":
            self._remember(event["idem"])
            return
        if kind == "release":
            self._apply_release(event)
        elif kind == "advisory":
            self._apply_advisory(event)
        elif kind == "exploited":
            self._apply_exploited(event)
        elif kind == "scan":
            self._apply_scan(event)
        elif kind == "change":
            self._apply_change(event)
        elif kind == "token":
            self._apply_token(event)
        elif kind == "plan":
            self._apply_plan(event)
        else:
            raise ValueError(f"unknown event type: {kind}")
        self._remember(event["idem"])
        day = event["day"]
        if day > self.highest_day:
            self.highest_day = day

    def to_dict(self) -> dict:
        """JSON-ready snapshot. Tuple keys are expanded; the planner index is rebuilt."""
        return {
            "highest_day": self.highest_day,
            "tokens": [
                {
                    "token": record["token"],
                    "caller": record["caller"],
                    "active": record["active"],
                }
                for record in self.tokens.values()
            ],
            "deployments": {
                deployment_id: {
                    "deployment_id": deployment["deployment_id"],
                    "team_id": deployment["team_id"],
                    "criticality": deployment["criticality"],
                    "windows": list(deployment["windows"]),
                    "packages": dict(deployment["packages"]),
                    "last_scan_day": deployment["last_scan_day"],
                }
                for deployment_id, deployment in self.deployments.items()
            },
            "releases": {
                package: list(versions) for package, versions in self.releases.items()
            },
            "advisories": {
                advisory_id: self.advisory_view(advisory_id)
                for advisory_id in self.advisories
            },
            "exposures": [
                {
                    "deployment_id": exposure["deployment_id"],
                    "advisory_id": exposure["advisory_id"],
                    "package": exposure["package"],
                    "opened_day": exposure["opened_day"],
                    "fix_by": exposure["fix_by"],
                }
                for exposure in self.exposures.values()
            ],
            "plans": {
                str(day): {
                    "day": plan["day"],
                    "slots": plan["slots"],
                    "upgrades": [
                        {
                            "deployment_id": item["deployment_id"],
                            "package": item["package"],
                            "version": item["version"],
                        }
                        for item in plan["upgrades"]
                    ],
                }
                for day, plan in self.plans.items()
            },
            "idempotency": [
                {
                    "caller": record["caller"],
                    "key": record["key"],
                    "method": record["method"],
                    "path": record["path"],
                    "body": record["body"],
                    "status": record["status"],
                    "response": record["response"],
                }
                for record in self.idempotency.values()
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "State":
        """Restore `to_dict()` after a JSON round trip. Raises ValueError if it is not ours."""
        if not isinstance(data, dict) or set(data) != _STATE_FIELDS:
            raise ValueError("state document has the wrong fields")
        state = cls()
        if not is_int(data["highest_day"], 0):
            raise ValueError("highest_day is not a valid day")
        state.highest_day = data["highest_day"]
        state._load_tokens(data["tokens"])
        state._load_deployments(data["deployments"])
        state._load_releases(data["releases"])
        state._load_advisories(data["advisories"])
        state._load_exposures(data["exposures"])
        state._load_plans(data["plans"])
        state._load_idempotency(data["idempotency"])
        return state

    @classmethod
    def from_reset(cls, body: dict) -> "State":
        """Build the post-reset state, or raise ValueError without a partial result."""
        if not isinstance(body, dict) or set(body) != _RESET_FIELDS:
            raise ValueError("reset body is not the reset document")
        teams = body["teams"]
        deployments = body["deployments"]
        if not isinstance(teams, list) or not isinstance(deployments, list):
            raise ValueError("reset teams or deployments is not a list")
        role_tokens = {}
        for name in ("feed_token", "scanner_token", "ops_token"):
            token = body[name]
            if not isinstance(token, str) or token == "":
                raise ValueError(f"{name} is not a token")
            role_tokens[name] = token
        team_rows = []
        seen_teams = set()
        for row in teams:
            if not isinstance(row, dict) or set(row) != {"team_id", "token"}:
                raise ValueError("a team row is not team_id and token")
            team_id = row["team_id"]
            token = row["token"]
            if not isinstance(team_id, str) or IDENT.fullmatch(team_id) is None:
                raise ValueError("team_id is not an id")
            if not isinstance(token, str) or token == "":
                raise ValueError("a team token is empty")
            if team_id in seen_teams:
                raise ValueError("team_id is duplicated")
            seen_teams.add(team_id)
            team_rows.append((team_id, token))
        deployment_rows = []
        seen_deployments = set()
        for row in deployments:
            if not isinstance(row, dict) or set(row) != {
                "deployment_id", "team_id", "criticality", "windows",
            }:
                raise ValueError("a deployment row has the wrong fields")
            deployment_id = row["deployment_id"]
            team_id = row["team_id"]
            if not isinstance(deployment_id, str) or IDENT.fullmatch(deployment_id) is None:
                raise ValueError("deployment_id is not an id")
            if not isinstance(team_id, str) or team_id not in seen_teams:
                raise ValueError("deployment team_id is not a listed team")
            if not is_int(row["criticality"], 1, 5):
                raise ValueError("criticality is out of range")
            if not valid_windows(row["windows"]):
                raise ValueError("windows are invalid")
            if deployment_id in seen_deployments:
                raise ValueError("deployment_id is duplicated")
            seen_deployments.add(deployment_id)
            deployment_rows.append(row)
        taken = set()
        for token in (*role_tokens.values(), *(token for _team, token in team_rows)):
            if token in taken:
                raise ValueError("tokens are not unique")
            taken.add(token)
        state = cls()
        for name, role in (
            ("feed_token", "feed"),
            ("scanner_token", "scanner"),
            ("ops_token", "ops"),
        ):
            token = role_tokens[name]
            state.tokens[token] = {"token": token, "caller": role, "active": True}
        for team_id, token in team_rows:
            state.tokens[token] = {
                "token": token, "caller": f"team:{team_id}", "active": True,
            }
        for row in deployment_rows:
            deployment_id = row["deployment_id"]
            state.deployments[deployment_id] = {
                "deployment_id": deployment_id,
                "team_id": row["team_id"],
                "criticality": row["criticality"],
                "windows": list(row["windows"]),
                "packages": {},
                "last_scan_day": None,
            }
        return state

    def _remember(self, idem: dict) -> None:
        record = _normalize_idem(idem)
        self.idempotency[(record["caller"], record["key"])] = record

    def _apply_release(self, event: dict) -> None:
        versions = self.releases.setdefault(event["package"], [])
        versions.append(event["version"])
        versions.sort(key=version_key)

    def _apply_advisory(self, event: dict) -> None:
        advisory = {
            "advisory_id": event["advisory_id"],
            "package": event["package"],
            "ranges": [_copy_range(item) for item in event["ranges"]],
            "severity": event["severity"],
            "likelihood": event["likelihood"],
            "published_day": event["day"],
            "exploited_day": None,
        }
        self.advisories[advisory["advisory_id"]] = advisory
        self.advisories_by_package.setdefault(advisory["package"], []).append(
            advisory["advisory_id"],
        )
        for deployment_id, deployment in self.deployments.items():
            version = deployment["packages"].get(advisory["package"])
            if version is not None and affected(version, advisory["ranges"]):
                self._open(deployment_id, advisory, event["day"])

    def _apply_exploited(self, event: dict) -> None:
        self.advisories[event["advisory_id"]]["exploited_day"] = event["day"]

    def _apply_scan(self, event: dict) -> None:
        deployment = self.deployments[event["deployment_id"]]
        deployment["packages"] = {
            item["package"]: item["version"] for item in event["packages"]
        }
        deployment["last_scan_day"] = event["day"]
        self._reconcile(event["deployment_id"], event["day"])

    def _apply_change(self, event: dict) -> None:
        deployment = self.deployments[event["deployment_id"]]
        if "criticality" in event:
            deployment["criticality"] = event["criticality"]
        if "windows" in event:
            deployment["windows"] = list(event["windows"])

    def _apply_token(self, event: dict) -> None:
        caller = event["caller"]
        for record in self.tokens.values():
            if record["active"] and record["caller"] == caller:
                record["active"] = False
        token = event["token"]
        self.tokens[token] = {"token": token, "caller": caller, "active": True}

    def _apply_plan(self, event: dict) -> None:
        self.plans[event["day"]] = {
            "day": event["day"],
            "slots": event["slots"],
            "upgrades": [
                {
                    "deployment_id": item["deployment_id"],
                    "package": item["package"],
                    "version": item["version"],
                }
                for item in event["upgrades"]
            ],
        }

    def _open(self, deployment_id: str, advisory: dict, day: int) -> None:
        key = (deployment_id, advisory["advisory_id"])
        if key in self.exposures:
            return
        self.exposures[key] = {
            "deployment_id": deployment_id,
            "advisory_id": advisory["advisory_id"],
            "package": advisory["package"],
            "opened_day": day,
            "fix_by": fix_by(day, advisory["severity"]),
        }

    def _reconcile(self, deployment_id: str, day: int) -> None:
        """Close exposures that no longer hold, and open the ones that start holding."""
        packages = self.deployments[deployment_id]["packages"]
        for key in list(self.exposures):
            if key[0] != deployment_id:
                continue
            exposure = self.exposures[key]
            version = packages.get(exposure["package"])
            advisory = self.advisories.get(exposure["advisory_id"])
            if (
                version is None
                or advisory is None
                or not affected(version, advisory["ranges"])
            ):
                del self.exposures[key]
        for package, version in packages.items():
            for advisory_id in self.advisories_by_package.get(package, ()):
                advisory = self.advisories[advisory_id]
                if affected(version, advisory["ranges"]):
                    self._open(deployment_id, advisory, day)

    def _load_tokens(self, rows) -> None:
        if not isinstance(rows, list):
            raise ValueError("tokens is not a list")
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"token", "caller", "active"}:
                raise ValueError("a token row has the wrong fields")
            token = row["token"]
            caller = row["caller"]
            active = row["active"]
            if not isinstance(token, str) or token == "" or token in self.tokens:
                raise ValueError("a token row is not unique")
            if not isinstance(caller, str) or caller == "":
                raise ValueError("a token caller is empty")
            if not isinstance(active, bool):
                raise ValueError("token active is not a boolean")
            self.tokens[token] = {"token": token, "caller": caller, "active": active}

    def _load_deployments(self, rows) -> None:
        if not isinstance(rows, dict):
            raise ValueError("deployments is not an object")
        for deployment_id, row in rows.items():
            if not isinstance(row, dict) or set(row) != {
                "deployment_id", "team_id", "criticality", "windows",
                "packages", "last_scan_day",
            }:
                raise ValueError("a deployment has the wrong fields")
            if row["deployment_id"] != deployment_id:
                raise ValueError("deployment_id does not match its key")
            if not is_int(row["criticality"], 1, 5) or not valid_windows(row["windows"]):
                raise ValueError("deployment criticality or windows are invalid")
            packages = row["packages"]
            if not isinstance(packages, dict):
                raise ValueError("deployment packages is not an object")
            cleaned = {}
            for name, version in packages.items():
                if (
                    not isinstance(name, str)
                    or not isinstance(version, str)
                    or not is_version(version)
                ):
                    raise ValueError("a deployment package is not a released version")
                cleaned[name] = version
            last = row["last_scan_day"]
            if last is not None and not is_int(last, 0):
                raise ValueError("last_scan_day is not a day")
            self.deployments[deployment_id] = {
                "deployment_id": deployment_id,
                "team_id": row["team_id"],
                "criticality": row["criticality"],
                "windows": list(row["windows"]),
                "packages": cleaned,
                "last_scan_day": last,
            }

    def _load_releases(self, rows) -> None:
        if not isinstance(rows, dict):
            raise ValueError("releases is not an object")
        for package, versions in rows.items():
            if not isinstance(versions, list):
                raise ValueError("a release list is not a list")
            self.releases[package] = list(versions)

    def _load_advisories(self, rows) -> None:
        if not isinstance(rows, dict):
            raise ValueError("advisories is not an object")
        for advisory_id, row in rows.items():
            if not isinstance(row, dict) or set(row) != {
                "advisory_id", "package", "ranges", "severity", "likelihood",
                "published_day", "exploited_day",
            }:
                raise ValueError("an advisory has the wrong fields")
            if row["advisory_id"] != advisory_id:
                raise ValueError("advisory_id does not match its key")
            exploited = row["exploited_day"]
            if exploited is not None and not is_int(exploited, 0):
                raise ValueError("exploited_day is not a day")
            ranges = [_copy_range(item) for item in row["ranges"]]
            self.advisories[advisory_id] = {
                "advisory_id": advisory_id,
                "package": row["package"],
                "ranges": ranges,
                "severity": row["severity"],
                "likelihood": row["likelihood"],
                "published_day": row["published_day"],
                "exploited_day": exploited,
            }
            self.advisories_by_package.setdefault(row["package"], []).append(advisory_id)

    def _load_exposures(self, rows) -> None:
        if not isinstance(rows, list):
            raise ValueError("exposures is not a list")
        for row in rows:
            if not isinstance(row, dict) or set(row) != {
                "deployment_id", "advisory_id", "package", "opened_day", "fix_by",
            }:
                raise ValueError("an exposure has the wrong fields")
            key = (row["deployment_id"], row["advisory_id"])
            if key in self.exposures:
                raise ValueError("an exposure is duplicated")
            self.exposures[key] = {
                "deployment_id": row["deployment_id"],
                "advisory_id": row["advisory_id"],
                "package": row["package"],
                "opened_day": row["opened_day"],
                "fix_by": row["fix_by"],
            }

    def _load_plans(self, rows) -> None:
        if not isinstance(rows, dict):
            raise ValueError("plans is not an object")
        for day_key, row in rows.items():
            if not isinstance(day_key, str) or not day_key.isdecimal():
                raise ValueError("a plan day is not a decimal day")
            day = int(day_key)
            if not isinstance(row, dict) or set(row) != {"day", "slots", "upgrades"}:
                raise ValueError("a plan has the wrong fields")
            if row["day"] != day:
                raise ValueError("plan day does not match its key")
            self.plans[day] = {
                "day": day,
                "slots": row["slots"],
                "upgrades": [
                    {
                        "deployment_id": item["deployment_id"],
                        "package": item["package"],
                        "version": item["version"],
                    }
                    for item in row["upgrades"]
                ],
            }

    def _load_idempotency(self, rows) -> None:
        if not isinstance(rows, list):
            raise ValueError("idempotency is not a list")
        for row in rows:
            record = _normalize_idem(row)
            key = (record["caller"], record["key"])
            if key in self.idempotency:
                raise ValueError("an idempotency key is duplicated")
            self.idempotency[key] = record
