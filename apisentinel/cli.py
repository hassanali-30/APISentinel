"""Command-line interface with deterministic JSON reports and CI exit codes."""
import argparse
import json
import sys
from pathlib import Path

from .audit import SEVERITY, audit
from .contract import run_contract


def read_json(file):
    return json.loads(Path(file).read_text(encoding="utf-8"))


def write_report(report, output):
    payload = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    if output:
        Path(output).write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="apisentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    static = sub.add_parser("audit", help="Audit an OpenAPI 3 JSON specification offline")
    static.add_argument("spec")
    static.add_argument("--public", action="append", default=[], metavar="METHOD /path")
    static.add_argument("--fail-on", choices=(*SEVERITY, "none"), default="high")
    static.add_argument("--output", type=Path)
    contract = sub.add_parser("contract", help="Verify explicit GET/HEAD status contracts on loopback")
    contract.add_argument("cases", help="JSON array of expected-status test cases")
    contract.add_argument("--base-url", required=True)
    contract.add_argument("--timeout", type=float, default=3.0)
    contract.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            findings = audit(read_json(args.spec), args.public)
            counts = {level: sum(f.severity == level for f in findings) for level in SEVERITY}
            write_report({"kind": "openapi_audit", "summary": counts,
                          "findings": [f.to_dict() for f in findings]}, args.output)
            return int(args.fail_on != "none" and
                       any(SEVERITY[f.severity] >= SEVERITY[args.fail_on] for f in findings))
        results = run_contract(args.base_url, read_json(args.cases), args.timeout)
        passed = sum(r.passed for r in results)
        write_report({"kind": "authorization_contract", "passed": passed, "failed": len(results) - passed,
                      "results": [r.to_dict() for r in results]}, args.output)
        return int(passed != len(results))
    except (OSError, ValueError) as error:
        print(f"apisentinel: {error}", file=sys.stderr)
        return 2
