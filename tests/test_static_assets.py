"""Regression tests ensuring live FastAPI serves frontend CSS/JS at root paths."""

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.config import load_settings
from backend.main import create_app


class TestStaticAssets(unittest.TestCase):
    def test_frontend_assets_served_with_expected_mime_types(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory(prefix="cf_assets_") as tmp:
            cfg = load_settings(
                repo_root=repo_root,
                data_dir=Path(tmp) / "var",
                gateways_env_path=Path(tmp) / "no_gateways.env",
            )
            client = TestClient(create_app(settings=cfg))
            checks = [
                ("/", 200, "text/html"),
                ("/health", 200, "application/json"),
                ("/css/tokens.css", 200, "text/css"),
                ("/css/glass.css", 200, "text/css"),
                ("/css/layout.css", 200, "text/css"),
                ("/js/app.js", 200, "javascript"),
                ("/js/api_client.js", 200, "javascript"),
                ("/js/charts.js", 200, "javascript"),
                ("/js/diagrams.js", 200, "javascript"),
                ("/js/diff_viewer.js", 200, "javascript"),
                ("/js/chain_verifier.js", 200, "javascript"),
                ("/favicon.ico", 204, ""),
            ]
            for path, expected_status, expected_mime in checks:
                resp = client.get(path)
                self.assertEqual(resp.status_code, expected_status, path)
                if expected_mime:
                    self.assertIn(expected_mime, resp.headers.get("content-type", ""), path)
