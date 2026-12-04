import csv
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from pydefender.cli import main
from pydefender.modules.integrity import fingerprint


class QuietHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:1")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def log_message(self, *args):
        pass


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def cli(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main([str(arg) for arg in args])
        self.assertEqual(status, code, err.getvalue())
        return out.getvalue()

    def report(self, *args, code=0):
        return json.loads(self.cli(*args, "--format", "json", code=code))

    def test_legacy(self):
        path = self.write("events", '{"level":"INFO"}\ninvalid\n')
        self.assertEqual(self.cli("hash", path).strip(), fingerprint(path))
        self.assertEqual(self.cli("verify", path, "a" * 64, code=1), "MISMATCH\n")
        self.cli("verify", path, "invalid", code=2)
        self.assertEqual(json.loads(self.cli("log-summary", path)), {"levels": {"info": 1}, "invalid_lines": 1})
        self.assertEqual(json.loads(self.cli("inventory", self.root))[0]["name"], "events")

    def test_integrity_baseline_and_exit_code(self):
        self.write("tree/changed", "before")
        removed = self.write("tree/removed", "before")
        baseline = self.root / "tree/baseline.json"
        self.cli("baseline", self.root / "tree", "--output", baseline)
        self.assertEqual(self.report("integrity", self.root / "tree", baseline)["findings"], [])
        self.write("tree/changed", "after")
        self.write("tree/added", "after")
        removed.unlink()
        document = self.report("integrity", self.root / "tree", baseline, "--fail-on", "medium", code=1)
        self.assertEqual({row["rule"] for row in document["findings"]},
                         {"file-added", "file-modified", "file-removed"})

    def test_log_patterns(self):
        path = self.write("auth.log", "Failed password for demo from 192.0.2.1 port 4\n"
                          "Accepted publickey for demo from 192.0.2.1 port 4\n")
        doc = self.report("log-analyze", path, "--threshold", 1)
        self.assertEqual([row["risk"] for row in doc["findings"]], ["medium", "high"])

    def test_config_audits(self):
        config = self.write("sshd_config", "PasswordAuthentication yes\nMatch User demo\nPermitRootLogin yes\n")
        doc = self.report("ssh-audit", config)
        self.assertEqual([row["rule"] for row in doc["findings"]], ["ssh-passwordauthentication", "ssh-match"])
        self.write("proc/sys/kernel/randomize_va_space", "0")
        doc = self.report("linux-audit", self.root)
        self.assertIn("linux-kernel-setting", [row["rule"] for row in doc["findings"]])

    @patch("pydefender.modules.network.sys.platform", "linux")
    @patch("pydefender.modules.network.subprocess.run")
    def test_passive_network(self, run):
        run.return_value = SimpleNamespace(stdout="fixture\n")
        document = self.report("network-inspect")
        self.assertEqual(document["data"]["neighbors"], ["fixture"])
        self.assertEqual(run.call_count, 3)

    def test_ioc(self):
        path = self.write("observations", "domain example.invalid and 192.0.2.42:443")
        indicators = self.write("indicators.json", json.dumps({
            "sha256": [fingerprint(path)], "ips": ["192.0.2.42"], "domains": ["example.invalid"],
        }))
        doc = self.report("ioc-scan", self.root, indicators)
        self.assertEqual({row["rule"] for row in doc["findings"]}, {"ioc-ip", "ioc-domain", "ioc-sha256"})

    def test_secrets_redacted_and_csv_safe(self):
        path = self.write("token.txt", "api_key = 'synthetic-test-only'")
        report_path = self.root / "secret.json"
        self.cli("secret-scan", path, "--format", "json", "--output", report_path)
        self.assertNotIn("synthetic-test-only", report_path.read_text())
        doc = self.report("report", report_path)
        self.assertEqual(doc["data"]["by_risk"]["medium"], 1)
        raw_doc = json.loads(report_path.read_text())
        raw_doc["findings"][0]["target"] = "=1+1"
        report_path.write_text(json.dumps(raw_doc))
        rows = list(csv.DictReader(io.StringIO(self.cli("report", report_path, "--format", "csv"))))
        self.assertEqual(rows[1]["target"], "'=1+1")

    @patch("pydefender.modules.http_audit.http.client.HTTPConnection")
    def test_http_does_not_follow_redirect(self, transport):
        connection = transport.return_value
        response = connection.getresponse.return_value
        response.status = 302
        response.getheaders.return_value = [
            ("Location", "http://127.0.0.1:1"), ("X-Content-Type-Options", "nosniff"),
        ]
        doc = self.report("http-audit", "http://127.0.0.1:1234/")
        self.assertEqual(doc["data"]["status"], 302)
        connection.request.assert_called_once()
        connection.close.assert_called_once()

    def test_http_loopback(self):
        try:
            server = HTTPServer(("127.0.0.1", 0), QuietHandler)
        except PermissionError:
            self.skipTest("This environment prohibits local sockets")
        with server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                doc = self.report("http-audit", f"http://127.0.0.1:{server.server_port}/")
                self.assertEqual(doc["data"]["status"], 302)
                self.assertIn("x-content-type-options", doc["data"]["observed_security_headers"])
            finally:
                server.shutdown()
                worker.join()

    @patch("pydefender.modules.tls_inspector.socket.create_connection")
    @patch("pydefender.modules.tls_inspector.ssl.create_default_context")
    def test_tls_verified_expiry(self, context, connect):
        tls = MagicMock()
        tls.getpeercert.return_value = {"notAfter": "Jan  1 00:00:00 2099 GMT", "subject": [], "issuer": []}
        tls.version.return_value = "TLSv1.3"
        context.return_value.wrap_socket.return_value.__enter__.return_value = tls
        doc = self.report("tls-inspect", "example.invalid", "--warn-days", 36500)
        self.assertTrue(doc["data"]["verified"])
        self.assertEqual(doc["findings"][0]["rule"], "tls-expiry")
        self.assertEqual(context.return_value.wrap_socket.call_args.kwargs["server_hostname"], "example.invalid")

    def test_invalid_report_and_preserved_input(self):
        path = self.write("broken.json", "[]")
        self.cli("report", path, code=2)
        self.cli("hash", path, "--output", path, code=2)
        self.assertEqual(path.read_text(), "[]")
