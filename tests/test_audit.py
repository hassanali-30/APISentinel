import unittest

from apisentinel.audit import audit


class AuditTests(unittest.TestCase):
    def doc(self, security=None, operations=None, servers=None, schemes=None):
        doc = {"openapi": "3.1.0", "paths": {"/accounts/{id}": operations or {"get": {"responses": {}}}},
               "components": {"securitySchemes": schemes if schemes is not None else {
                   "token": {"type": "http", "scheme": "bearer"}}}}
        if security is not None:
            doc["security"] = security
        if servers is not None:
            doc["servers"] = servers
        return doc

    def rules(self, doc, public=()):
        return {finding.rule for finding in audit(doc, public)}

    def test_global_security_is_inherited(self):
        self.assertNotIn("OPTIONAL_AUTH", self.rules(self.doc([{"token": []}])))

    def test_operation_override(self):
        doc = self.doc([{"token": []}], {"get": {"security": []}})
        self.assertIn("OPTIONAL_AUTH", self.rules(doc))

    def test_anonymous_alternative(self):
        self.assertIn("OPTIONAL_AUTH", self.rules(self.doc([{"token": []}, {}])))

    def test_public_allowlist_is_exact(self):
        doc = self.doc([], {"get": {}, "post": {}})
        results = [f.location for f in audit(doc, ["GET /accounts/{id}"]) if f.rule == "OPTIONAL_AUTH"]
        self.assertEqual(results, ["POST /accounts/{id}"])

    def test_undefined_scheme(self):
        self.assertIn("UNKNOWN_SECURITY_SCHEME", self.rules(self.doc([{"missing": []}])))

    def test_malformed_server_url_has_contextual_error(self):
        with self.assertRaisesRegex(ValueError, r"root\.servers\[0\]: invalid server URL"):
            audit(self.doc(servers=[{"url": "http://[::1"}]))

    def test_remote_plaintext(self):
        self.assertIn("TRANSPORT_HTTP", self.rules(self.doc(servers=[{"url": "http://api.example.test"}])))

    def test_loopback_plaintext(self):
        self.assertNotIn("TRANSPORT_HTTP", self.rules(self.doc(servers=[{"url": "http://127.0.0.1:8000"}])))

    def test_operation_transport_override(self):
        doc = self.doc(operations={"get": {"servers": [{"url": "http://api.example.test"}]}})
        self.assertIn("TRANSPORT_HTTP", self.rules(doc))

    def test_query_key(self):
        doc = self.doc(schemes={"key": {"type": "apiKey", "in": "query"}})
        self.assertIn("QUERY_API_KEY", self.rules(doc))

    def test_object_authorization_review(self):
        self.assertIn("OBJECT_AUTH_REVIEW", self.rules(self.doc([{"token": []}])))

    def test_rate_limit_documented(self):
        doc = self.doc(operations={"get": {"responses": {"429": {}}}})
        self.assertNotIn("RATE_LIMIT_REVIEW", self.rules(doc))

    def test_referenced_path_is_reported(self):
        doc = {"openapi": "3.0.3", "paths": {"/ref": {"$ref": "#/external"}}}
        self.assertIn("UNRESOLVED_REFERENCE", self.rules(doc))

    def test_invalid_format(self):
        with self.assertRaises(ValueError):
            audit({"swagger": "2.0"})

    def test_invalid_requirements(self):
        with self.assertRaises(ValueError):
            audit(self.doc(security="token"))

    def test_deterministic_report(self):
        doc = self.doc([{"missing": []}])
        self.assertEqual(audit(doc), audit(doc))
