"""End-to-end CLI tests for BlastSim."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from blastsim.cli import main


class TestCLI(unittest.TestCase):
    def test_demo_returns_exit_code_2_when_blocked(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["demo", "--format", "json"])
        self.assertEqual(code, 2)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["status"], "BLOCKED")
        self.assertGreaterEqual(payload["overall_score"], 80)
        self.assertEqual(len(payload["findings"]), 2)

    def test_demo_markdown_and_html_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "report.html"
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["demo", "--format", "markdown", "--html", str(html_out), "--no-fail"])
            self.assertEqual(code, 0)
            md = buf.getvalue()
            self.assertIn("<!-- blastsim-report -->", md)
            self.assertIn("BlastSim Flight-Simulator Report", md)
            self.assertTrue(html_out.exists())
            html_content = html_out.read_text(encoding="utf-8")
            self.assertIn("<svg", html_content)
            self.assertIn("svc-invoice-pdf-prod", html_content)


if __name__ == "__main__":
    unittest.main()
