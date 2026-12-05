"""Diagnostics support for LocalTuya."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    CONF_CLIENT_ID,
    CONF_CLIENT_SECRET,
    CONF_DEVICES,
    CONF_HOST,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntry

from . import HassLocalTuyaData
from .const import CONF_LOCAL_KEY, CONF_NO_CLOUD, CONF_USER_ID, DATA_DISCOVERY, DOMAIN

CLOUD_DEVICES = "cloud_devices"
DEVICE_CONFIG = "device_config"
DEVICE_CLOUD_INFO = "device_cloud_info"

TO_REDACT = {
    CONF_CLIENT_ID,
    CONF_CLIENT_SECRET,
    CONF_HOST,
    CONF_LOCAL_KEY,
    CONF_USER_ID,
    "access_token",
    "ip",
    "key",
    "lat",
    "localKey",
    "lon",
    "owner_id",
    "refresh_token",
    "uid",
}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    data = dict(entry.data)
    hass_localtuya: HassLocalTuyaData = hass.data[DOMAIN][entry.entry_id]
    tuya_api = hass_localtuya.cloud_data
    if data.get(CONF_NO_CLOUD, True) is not True:
        await hass.async_create_task(tuya_api.async_get_devices_dps_query())
    data[CLOUD_DEVICES] = tuya_api.device_list
    if discovery := hass.data[DOMAIN].get(DATA_DISCOVERY):
        data["Discovered_Devices"] = discovery.devices
    return async_redact_data(data, TO_REDACT)


async def async_get_device_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry, device: DeviceEntry
) -> dict[str, Any]:
    """Return diagnostics for a device entry."""
    dev_id = list(device.identifiers)[0][1].split("_")[-1]
    data = {DEVICE_CONFIG: entry.data[CONF_DEVICES][dev_id]}

    hass_localtuya: HassLocalTuyaData = hass.data[DOMAIN][entry.entry_id]
    tuya_api = hass_localtuya.cloud_data
    if dev_id in tuya_api.device_list:
        await tuya_api.async_get_device_functions(dev_id)
        data[DEVICE_CLOUD_INFO] = tuya_api.device_list[dev_id]

    if discovery := hass.data[DOMAIN].get(DATA_DISCOVERY):
        data["Discovered_Devices"] = discovery.devices.get(dev_id)
    return async_redact_data(data, TO_REDACT)
