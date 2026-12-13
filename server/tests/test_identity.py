"""Shared naming contracts and display branding; no real endpoints or services."""

import json
import re
from pathlib import Path
from xml.etree import ElementTree

from fastapi.testclient import TestClient

from eam_server import identity
from eam_server.web import create_app

ROOT = Path(__file__).resolve().parents[2]


def test_generated_names_match_the_shared_manifest():
    manifest = json.loads((ROOT / "shared/identity.json").read_text())
    go = (ROOT / "agent/internal/identity/identity.go").read_text()
    for name, expected in manifest.items():
        assert getattr(identity, name) == expected
        go_name = "".join(part.title() for part in name.split("_"))
        match = re.search(r"^\s*" + re.escape(go_name) + r"\s*=\s*(\".*\")$", go, re.MULTILINE)
        assert match is not None, go_name
        assert json.loads(match.group(1)) == expected


def test_installer_accepts_shared_identity_parameters():
    ns = {"w": "http://schemas.microsoft.com/wix/2006/wi"}
    root = ElementTree.parse(ROOT / "deploy/build/eam-agent.wxs").getroot()
    product = root.find("w:Product", ns)
    assert product.attrib["Name"] == "$(var.ProductName) Agent"
    assert product.attrib["Manufacturer"] == "$(var.ProductName)"
    package = product.find("w:Package", ns)
    assert package.attrib["Comments"] == "Runs as the $(var.ServiceName) service"
    install = root.find(".//w:Directory[@Id='INSTALLDIR']", ns)
    assert install.attrib["Name"] == "$(var.DirectoryName)"


def test_login_and_api_title_use_shared_brand(env, monkeypatch):
    settings, keys, engine = env
    monkeypatch.setattr(identity, "PRODUCT_NAME", "Brand consistency probe")
    app = create_app(settings, keys, engine)
    assert app.title == identity.PRODUCT_NAME
    response = TestClient(app).get("/login")
    assert response.status_code == 200
    assert identity.PRODUCT_NAME in response.text
    assert "{{ brand }}" not in response.text
