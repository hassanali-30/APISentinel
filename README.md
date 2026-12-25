# APISentinel

**API security auditing and authorization contract testing.** A lightweight defensive security engineering tool for checking OpenAPI specifications and verifying explicit access-control expectations against a locally running API.

APISentinel is written in Python and has no third-party runtime dependencies.

## Capabilities

| Check | Evidence | Scope |
|---|---|---|
| Anonymous access | OpenAPI security requirements and overrides | Offline |
| Undefined security schemes | References to declared schemes | Offline |
| Plaintext transport | Root, path and operation server URLs | Offline |
| Credential placement | API keys in query strings | Offline |
| Token and object authorization | Review recommendations | Offline |
| Rate-limit documentation | Declared 429/default responses | Offline |
| Authorization contracts | Actual HTTP status against explicit expectations | Local GET/HEAD requests |

A finding is a review signal, not proof of an exploitable vulnerability. Authentication implementation, object ownership, rate-limit enforcement and token validation require runtime verification.

## Architecture

```mermaid
flowchart LR
    O[OpenAPI JSON] --> A[Static rules]
    C[Explicit access contracts] --> V[Target and case validation]
    V --> H[Loopback HTTP client]
    H --> L[Local API]
    L --> H
    H --> R[Expected / actual comparison]
    A --> J[JSON report]
    R --> J
    J --> X[CLI exit / CI gate]
```

- `audit.py`: static rule engine with deterministic ordering and actionable findings.
- `contract.py`: bounded, read-only authorization contract runner. Credentials are read from environment variables, and response bodies are not collected.
- `cli.py`: JSON reports, severity gates and exit codes.
- `examples/`: synthetic API, OpenAPI fixture and an owner/non-owner test contract.
- `tests/`: unit and HTTP integration tests.

## Quick start

Python 3.10 or newer.

```bash
git clone https://github.com/hassanali-30/APISentinel.git
cd APISentinel
python -m apisentinel --help
python -m apisentinel audit examples/openapi.json --public 'GET /health' --fail-on high
```

Explicitly allowlist intentionally public operations using repeated `--public 'METHOD /path'` arguments. This suppresses only the anonymous-access finding for those operations. Use `--output report.json` to persist the report and `--fail-on medium` to enforce a stricter CI gate.

### Local authorization contract

Start the synthetic local API in one terminal:

```bash
python examples/demo_api.py
```

In another terminal:

```bash
DEMO_ALICE_TOKEN=demo-alice python -m apisentinel contract examples/contracts.json --base-url http://127.0.0.1:8765
```

The example contract checks four synthetic cases: public health endpoint, anonymous account access, owner access, and denial of access to a different owner's account. The sample tokens are intentionally fake test fixtures.

### Example contract format

```json
[
  {
    "name": "owner-account",
    "method": "GET",
    "path": "/accounts/1",
    "bearer_env": "DEMO_ALICE_TOKEN",
    "expected_status": 200
  }
]
```

Cases use exact, known routes and expected status codes. They do not discover resources, mutate data, enumerate identifiers or attempt authentication bypass. The runner supports literal IPv4/IPv6 loopback origins only; redirects are not followed, and response bodies are ignored.

## Test and CI

```bash
python -m unittest discover -s tests -v
python -m compileall -q apisentinel examples tests
```

GitHub Actions is configured for Python 3.10, 3.12 and 3.13.

| Exit code | Meaning |
|---|---|
| 0 | All contract cases pass, or static findings are below the selected threshold |
| 1 | A contract failed or the selected severity threshold was reached |
| 2 | Input, configuration or file error |

## Security boundaries and limitations

Use only on APIs you own or are authorized to assess. The runtime runner is deliberately restricted to local loopback and GET/HEAD requests. The static audit parses JSON OpenAPI 3.x; it does not fetch external references, parse YAML, validate JWTs, perform load testing or claim comprehensive OWASP API coverage. Bundle referenced schemas before scanning and review informational findings manually. Configure the local service to use synthetic records and short-lived test credentials.

API security coverage includes practical review signals for authentication, object-level authorization, security configuration and throttling documentation. Additional production coverage should be built into the application under test.
