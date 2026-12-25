from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
import json
import unittest

from apisentinel.cli import main
from apisentinel.contract import run_contract, validate_contract
from examples.demo_api import DemoHandler


class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def case(self, **kwargs):
        return {"name": "health", "path": "/health", "expected_status": 200, **kwargs}

    def test_demo_contract(self):
        cases = json.loads(Path("examples/contracts.json").read_text())
        with patch.dict("os.environ", {"DEMO_ALICE_TOKEN": "demo-alice"}):
            result = run_contract(self.base, cases)
        self.assertEqual(len(result), 4)
        self.assertTrue(all(item.passed for item in result))

    def test_mismatch(self):
        result = run_contract(self.base, [self.case(expected_status=401)])[0]
        self.assertFalse(result.passed)
        self.assertEqual(result.actual_status, 200)

    def test_redirect_not_followed(self):
        result = run_contract(self.base, [self.case(path="/redirect", expected_status=302)])[0]
        self.assertTrue(result.passed)

    def test_non_loopback_disallowed(self):
        for origin in ("http://example.com", "http://localhost", "http://127.0.0.1@example.com",
                       "http://127.0.0.1/path", "http://127.0.0.1?q=x"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                validate_contract(origin, [self.case()])

    def test_paths_validated(self):
        for path in ("//example.com", "/bad\r\n", "/path?token=x", "/path#fragment", "/back\\slash"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_contract(self.base, [self.case(path=path)])

    def test_write_methods_disallowed(self):
        with self.assertRaises(ValueError):
            validate_contract(self.base, [self.case(method="POST")])

    def test_duplicate_case_name(self):
        with self.assertRaises(ValueError):
            validate_contract(self.base, [self.case(), self.case()])

    def test_missing_token(self):
        with patch.dict("os.environ", {}, clear=True), self.assertRaises(ValueError):
            validate_contract(self.base, [self.case(bearer_env="MISSING_TOKEN")])

    def test_invalid_status(self):
        with self.assertRaises(ValueError):
            validate_contract(self.base, [self.case(expected_status=True)])

    def test_report_excludes_credentials(self):
        with patch.dict("os.environ", {"DEMO_TOKEN": "demo-alice"}):
            result = run_contract(self.base, [self.case(bearer_env="DEMO_TOKEN")])[0].to_dict()
        self.assertNotIn("demo-alice", json.dumps(result))

    def test_cli_report_and_exit_status(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / "cases.json"
            source.write_text(json.dumps([self.case(expected_status=403)]))
            with redirect_stdout(StringIO()) as stdout:
                result = main(["contract", str(source), "--base-url", self.base])
            self.assertEqual(result, 1)
            self.assertEqual(json.loads(stdout.getvalue())["failed"], 1)

    def test_cli_invalid_target(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / "cases.json"
            source.write_text(json.dumps([self.case()]))
            with redirect_stderr(StringIO()):
                self.assertEqual(main(["contract", str(source), "--base-url", "http://example.com"]), 2)
