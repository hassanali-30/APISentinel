"""Bounded, read-only HTTP contract checks against literal loopback hosts."""
from dataclasses import asdict, dataclass
from http.client import HTTPConnection, HTTPSConnection, HTTPException
from urllib.parse import urlsplit
import os
import re

LOOPBACK = {"127.0.0.1", "::1"}
ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]*$")
CASE_NAME = re.compile(r"^[a-zA-Z0-9_.-]{1,100}$")
MAX_CASES = 100


@dataclass(frozen=True)
class ContractResult:
    name: str
    expected_status: int
    actual_status: int | None
    passed: bool
    reason: str

    def to_dict(self):
        return asdict(self)


def validate_contract(base_url: str, cases: list) -> tuple:
    target = urlsplit(base_url)
    if (target.scheme not in {"http", "https"} or target.hostname not in LOOPBACK
            or target.username is not None or target.password is not None
            or target.query or target.fragment or target.path not in {"", "/"}):
        raise ValueError("Target must be an HTTP(S) origin on 127.0.0.1 or [::1]")
    port = target.port or (443 if target.scheme == "https" else 80)
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
        raise ValueError(f"Contract must contain 1–{MAX_CASES} explicit cases")
    names = set()
    prepared = []
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("Each case must be an object")
        name = case.get("name")
        path = case.get("path")
        expected = case.get("expected_status")
        if not isinstance(name, str) or not CASE_NAME.fullmatch(name) or name in names:
            raise ValueError("Cases require unique safe names (letters, digits, dots, underscores, dashes)")
        names.add(name)
        if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
                or any(ord(char) < 33 or ord(char) > 126 for char in path)
                or "\\" in path or "?" in path or "#" in path):
            raise ValueError(f"{name}: use a literal origin-relative path without query or fragment")
        if type(expected) is not int or not 100 <= expected <= 599:
            raise ValueError(f"{name}: expected_status must be an HTTP status code")
        method = case.get("method", "GET")
        if method not in ("GET", "HEAD"):
            raise ValueError(f"{name}: only GET and HEAD are permitted")
        token_name = case.get("bearer_env")
        headers = {}
        if token_name is not None:
            if not isinstance(token_name, str) or not ENV_NAME.fullmatch(token_name):
                raise ValueError(f"{name}: invalid bearer_env variable name")
            token = os.environ.get(token_name)
            if not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
                raise ValueError(f"{name}: bearer environment variable missing or invalid")
            headers["Authorization"] = "Bearer " + token
        prepared.append((name, method, path, expected, headers))
    return target, port, prepared


def run_contract(base_url: str, cases: list, timeout: float = 3.0) -> list[ContractResult]:
    if not 0 < timeout <= 10:
        raise ValueError("Timeout must be greater than 0 and no more than 10 seconds")
    target, port, prepared = validate_contract(base_url, cases)
    connection_type = HTTPSConnection if target.scheme == "https" else HTTPConnection
    results = []
    for name, method, path, expected, headers in prepared:
        connection = connection_type(target.hostname, port, timeout=timeout)
        try:
            connection.request(method, path, headers={**headers, "User-Agent": "APISentinel/0.1"})
            response = connection.getresponse()
            actual = response.status
            # Do not read, retain or print response bodies; redirects are never followed.
            response.close()
            results.append(ContractResult(name, expected, actual, actual == expected,
                                          "status matched" if actual == expected else "unexpected status"))
        except (OSError, HTTPException):
            results.append(ContractResult(name, expected, None, False, "connection or protocol error"))
        finally:
            connection.close()
    return results
