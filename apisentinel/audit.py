"""Static, network-free inspection of OpenAPI 3 JSON documents."""
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

METHODS = frozenset(("get", "put", "post", "delete", "options", "head", "patch", "trace"))
SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    location: str
    message: str
    recommendation: str

    def to_dict(self):
        return asdict(self)


def audit(document: dict, public_operations=()) -> list[Finding]:
    if not isinstance(document, dict) or not str(document.get("openapi", "")).startswith("3."):
        raise ValueError("Expected an OpenAPI 3.x JSON object")
    paths = document.get("paths", {})
    if not isinstance(paths, dict):
        raise ValueError("OpenAPI paths must be an object")
    components = document.get("components", {})
    if not isinstance(components, dict):
        raise ValueError("OpenAPI components must be an object")
    schemes = components.get("securitySchemes", {})
    if not isinstance(schemes, dict):
        raise ValueError("securitySchemes must be an object")
    findings = []
    public = set(public_operations)

    def add(rule, severity, location, message, recommendation):
        findings.append(Finding(rule, severity, location, message, recommendation))

    def check_servers(servers, location):
        if not isinstance(servers, list):
            raise ValueError(f"{location}: servers must be an array")
        for i, server in enumerate(servers):
            if not isinstance(server, dict) or not isinstance(server.get("url"), str):
                raise ValueError(f"{location}: server must contain a URL")
            try:
                parsed = urlsplit(server["url"])
                hostname = parsed.hostname
            except ValueError as exc:
                raise ValueError(f"{location}.servers[{i}]: invalid server URL") from exc
            if parsed.scheme.lower() == "http" and hostname not in {"localhost", "127.0.0.1", "::1"}:
                add("TRANSPORT_HTTP", "high", f"{location}.servers[{i}]",
                    "An API server declares unencrypted HTTP.",
                    "Use HTTPS outside explicitly local development environments.")

    check_servers(document.get("servers", []), "root")
    for name, scheme in sorted(schemes.items()):
        if not isinstance(scheme, dict):
            raise ValueError(f"Security scheme {name} must be an object")
        where = f"components.securitySchemes.{name}"
        if "$ref" in scheme:
            add("UNRESOLVED_REFERENCE", "info", where,
                "Referenced security scheme requires manual resolution.",
                "Bundle references locally before auditing.")
            continue
        if scheme.get("type") == "apiKey" and scheme.get("in") == "query":
            add("QUERY_API_KEY", "high", where, "API key is passed in the query string.",
                "Use an authorization header and avoid logging credentials.")
        if scheme.get("type") == "http" and str(scheme.get("scheme", "")).lower() == "basic":
            add("BASIC_AUTH", "medium", where, "HTTP Basic authentication is declared.",
                "Require TLS and evaluate short-lived token authentication.")
        if scheme.get("type") == "http" and str(scheme.get("scheme", "")).lower() == "bearer":
            add("BEARER_REVIEW", "info", where,
                "Bearer authentication requires runtime verification; the schema cannot prove token validation.",
                "Verify signature, permitted algorithms, issuer, audience, expiration and key rotation in integration tests.")

    for path, path_item in sorted(paths.items()):
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(path_item, dict):
            raise ValueError("Invalid OpenAPI path item")
        if "$ref" in path_item:
            add("UNRESOLVED_REFERENCE", "info", path, "Referenced path item was not expanded.",
                "Bundle references locally before auditing.")
        if "servers" in path_item:
            check_servers(path_item["servers"], path)
        for method, operation in sorted(path_item.items()):
            if method not in METHODS:
                continue
            where = f"{method.upper()} {path}"
            if not isinstance(operation, dict):
                raise ValueError(f"{where}: operation must be an object")
            if "servers" in operation:
                check_servers(operation["servers"], where)
            requirements = operation.get("security", document.get("security", []))
            if not isinstance(requirements, list) or any(not isinstance(r, dict) for r in requirements):
                raise ValueError(f"{where}: invalid security requirements")
            if where not in public and (not requirements or any(not req for req in requirements)):
                add("OPTIONAL_AUTH", "high", where,
                    "The specification allows an unauthenticated request.",
                    "Require a security scheme or explicitly document intentional public access.")
            for requirement in requirements:
                for scheme_name in sorted(requirement):
                    if scheme_name not in schemes:
                        add("UNKNOWN_SECURITY_SCHEME", "high", where,
                            f"Security scheme '{scheme_name}' is not defined.",
                            "Declare the scheme or correct the operation's security requirement.")
            if any(part.startswith("{") and part.endswith("}") for part in path.split("/")) and requirements:
                add("OBJECT_AUTH_REVIEW", "info", where,
                    "Parameterized resource route: authentication alone does not prove object-level authorization.",
                    "Add owner/non-owner authorization integration tests using synthetic resources.")
            responses = operation.get("responses", {})
            if isinstance(responses, dict) and "429" not in responses and "default" not in responses:
                add("RATE_LIMIT_REVIEW", "info", where,
                    "No explicit 429 or default response is documented.",
                    "Review runtime quotas and document throttling behavior; this is not proof of missing limits.")
    return sorted(set(findings), key=lambda f: (-SEVERITY[f.severity], f.location, f.rule, f.message))
