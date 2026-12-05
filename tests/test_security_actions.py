"""Check that raw LocalTuya actions enforce Home Assistant authorization."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import Unauthorized

from custom_components.localtuya import async_setup
from custom_components.localtuya.discovery import TuyaDiscovery
from custom_components.localtuya.remote import async_setup_services


@pytest.fixture
async def hass(tmp_path, monkeypatch):
    # Existing device tests replace asyncio.get_running_loop globally.
    monkeypatch.setattr(asyncio, "get_running_loop", asyncio.events.get_running_loop)
    return HomeAssistant(str(tmp_path))


@pytest.mark.parametrize(
    ("service", "data"),
    [
        ("reload", {}),
        ("set_dp", {"device_id": "device", "dp": 1, "value": True}),
        ("update_dps", {"device_id": "device", "dps": [1]}),
        (
            "remote_add_code",
            {
                "target": "remote",
                "device_name": "example",
                "command_name": "power",
                "base64": "YQ==",
            },
        ),
    ],
)
async def test_non_admin_cannot_call_privileged_service(
    hass, monkeypatch, service, data
):
    hass.auth = SimpleNamespace(
        async_get_user=AsyncMock(return_value=SimpleNamespace(is_admin=False))
    )
    hass.config_entries = Mock()
    monkeypatch.setattr(TuyaDiscovery, "start", AsyncMock())

    await async_setup(hass, {})
    await async_setup_services(hass, [])

    with pytest.raises(Unauthorized):
        await hass.services.async_call(
            "localtuya",
            service,
            data,
            blocking=True,
            context=Context(user_id="readonly"),
        )


async def test_admin_can_add_remote_code(hass):
    hass.auth = SimpleNamespace(
        async_get_user=AsyncMock(return_value=SimpleNamespace(is_admin=True))
    )
    remote = SimpleNamespace(
        device_entry=SimpleNamespace(id="remote"), save_new_command=AsyncMock()
    )
    await async_setup_services(hass, [remote])

    await hass.services.async_call(
        "localtuya",
        "remote_add_code",
        {
            "target": "remote",
            "device_name": "example",
            "command_name": "power",
            "base64": "YQ==",
        },
        blocking=True,
        context=Context(user_id="admin"),
    )

    remote.save_new_command.assert_awaited_once_with("example", "power", "YQ==")
