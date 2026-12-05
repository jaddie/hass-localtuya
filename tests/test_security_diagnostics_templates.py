"""Regression tests for diagnostic redaction and template file containment."""

import os
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from custom_components.localtuya import diagnostics
from custom_components.localtuya.core import helpers


async def test_diagnostics_redact_credentials_without_mutating_sources():
    device_id = "example"
    config = {"local_key": "device-key", "host": "192.0.2.1", "model": "Example"}
    cloud = {"local_key": "cloud-key", "uid": "account"}
    discovered = {"nested": [{"localKey": "broadcast-key", "ip": "192.0.2.1"}]}
    entry = SimpleNamespace(
        entry_id="entry",
        data={
            "devices": {device_id: config},
            "client_id": "client",
            "client_secret": "secret",
            "user_id": "user",
        },
    )
    device = SimpleNamespace(identifiers={("localtuya", f"localtuya_{device_id}")})
    hass = SimpleNamespace(
        data={
            "localtuya": {
                entry.entry_id: SimpleNamespace(
                    cloud_data=SimpleNamespace(
                        device_list={device_id: cloud},
                        async_get_device_functions=AsyncMock(),
                    )
                ),
                "discovery": SimpleNamespace(devices={device_id: discovered}),
            }
        }
    )

    entry_result = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    device_result = await diagnostics.async_get_device_diagnostics(hass, entry, device)

    assert entry_result["client_id"] == "**REDACTED**"
    assert entry_result["client_secret"] == "**REDACTED**"
    assert entry_result["user_id"] == "**REDACTED**"
    assert (
        entry_result["devices"][device_id]
        == device_result["device_config"]
        == {
            "local_key": "**REDACTED**",
            "host": "**REDACTED**",
            "model": "Example",
        }
    )
    assert (
        entry_result["cloud_devices"][device_id]
        == device_result["device_cloud_info"]
        == {"local_key": "**REDACTED**", "uid": "**REDACTED**"}
    )
    assert (
        entry_result["Discovered_Devices"][device_id]
        == device_result["Discovered_Devices"]
        == {"nested": [{"localKey": "**REDACTED**", "ip": "**REDACTED**"}]}
    )
    assert config["local_key"] == "device-key"
    assert cloud["local_key"] == "cloud-key"
    assert discovered["nested"][0]["localKey"] == "broadcast-key"


def test_templates_round_trip_and_reject_outside_files(tmp_path, monkeypatch):
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    monkeypatch.setattr(
        helpers.templates_dir, "__file__", str(template_dir / "__init__.py")
    )
    original = "- switch: {id: 1}\n"
    outside = tmp_path / "outside.yaml"
    outside.write_text(original, encoding="utf-8")
    (template_dir / "link.yaml").symlink_to(outside)
    os.link(outside, template_dir / "hardlink.yaml")
    (template_dir / "include.yml").write_text(
        "!include ../outside.yaml\n", encoding="utf-8"
    )

    config = {"entities": [{"platform": "switch", "id": "2"}]}
    helpers.templates.export_config(config, "Example switch")
    assert helpers.templates.import_config("Example_switch.yaml") == config["entities"]
    assert set(helpers.templates.list_templates()) == {
        "Example_switch.yaml",
        "include.yml",
    }

    for filename in (str(outside), "../outside.yaml", "link.yaml", "hardlink.yaml"):
        with pytest.raises((OSError, ValueError)):
            helpers.templates.import_config(filename)
        with pytest.raises((OSError, ValueError)):
            helpers.templates.export_config(config, filename)

    with pytest.raises(ValueError, match="invalid YAML"):
        helpers.templates.import_config("include.yml")
    assert outside.read_text(encoding="utf-8") == original
