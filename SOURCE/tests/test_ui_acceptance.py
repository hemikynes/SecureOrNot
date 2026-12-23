import importlib
import os
import tempfile

import pytest
from fastapi.testclient import TestClient

from security_scanner.models import ProjectProfile

SCAN_ID = "scan-20261222000000-uitest"


@pytest.fixture(scope="module")
def ui_client():
    with tempfile.TemporaryDirectory(prefix="secureornot-ui-test-") as td:
        old_home = os.environ.get("SECURITY_SCANNER_HOME")
        os.environ["SECURITY_SCANNER_HOME"] = td
        try:
            import security_scanner.web as web_mod

            importlib.reload(web_mod)
            profile = ProjectProfile(
                source="ui-fixture",
                workspace_path="/tmp/ui-fixture",
                languages=["python"],
            )
            web_mod.orchestrator.db.create_scan(
                SCAN_ID, profile, "2026-12-22T00:00:00+00:00"
            )
            web_mod.orchestrator.db.finish_scan(
                SCAN_ID,
                status="COMPLETED",
                finished_at="2026-12-22T00:00:01+00:00",
                duration_sec=1.0,
                summary={"by_severity": {"LOW": 1}, "total": 1},
                tool_runs=[],
                findings=[],
            )
            with TestClient(web_mod.app) as client:
                yield client, web_mod
        finally:
            if old_home is None:
                os.environ.pop("SECURITY_SCANNER_HOME", None)
            else:
                os.environ["SECURITY_SCANNER_HOME"] = old_home


def test_home_tr_and_en(ui_client):
    client, _ = ui_client
    r_tr = client.get("/?lang=tr")
    assert r_tr.status_code == 200 and "SecureOrNot" in r_tr.text
    assert "<title>SecureOrNot?</title>" in r_tr.text
    assert "HTML raporu" in r_tr.text and "JSON raporu" in r_tr.text

    r_en = client.get("/?lang=en")
    assert r_en.status_code == 200 and "SecureOrNot" in r_en.text
    assert "<title>SecureOrNot?</title>" in r_en.text


def test_static_assets_present(ui_client):
    client, _ = ui_client
    for asset in (
        "/static/app.css",
        "/static/pdf-download.js",
        "/static/branding/report-tr.png",
        "/static/branding/report-en.png",
        "/static/branding/nav-dark.png",
    ):
        r = client.get(asset)
        assert r.status_code == 200


def test_scan_detail_and_report_view(ui_client):
    client, _ = ui_client
    r_tr = client.get(f"/scans/{SCAN_ID}?lang=tr")
    assert r_tr.status_code == 200 and SCAN_ID in r_tr.text
    r_en = client.get(f"/scans/{SCAN_ID}?lang=en")
    assert r_en.status_code == 200 and SCAN_ID in r_en.text
    r_rep = client.get(f"/reports/{SCAN_ID}/view?lang=tr&mode=summary")
    assert r_rep.status_code == 200 and "SecureOrNot" in r_rep.text


def test_empty_custom_profile_blocked(ui_client):
    client, _ = ui_client
    r = client.post(
        "/scan-init",
        data={"source": "https://github.com/example/repo", "profile": "custom"},
    )
    assert r.status_code in (400, 403, 405, 422)
