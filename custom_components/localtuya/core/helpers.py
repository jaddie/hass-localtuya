"""
Helpers functions for HASS-LocalTuya.
"""

import os
import stat
from enum import Enum
from pathlib import Path
from typing import NamedTuple

from homeassistant.const import CONF_ENTITIES, CONF_PLATFORM
from homeassistant.util.yaml import dump
from yaml import YAMLError, safe_load

import custom_components.localtuya.templates as templates_dir

_TEMPLATE_SUFFIXES = {".yaml", ".yml"}


def _open_template(filename: str, mode: str):
    """Open a regular YAML file directly inside the template directory."""
    if (
        not isinstance(filename, str)
        or any(separator in filename for separator in ("/", "\\", "\0"))
        or Path(filename).suffix.lower() not in _TEMPLATE_SUFFIXES
    ):
        raise ValueError("Choose a .yaml or .yml filename in the template directory")

    def opener(name, flags):
        directory = os.open(
            Path(templates_dir.__file__).parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            fd = os.open(
                name,
                (flags & ~os.O_TRUNC) | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600,
                dir_fd=directory,
            )
        finally:
            os.close(directory)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Choose a regular template file without links")
            if flags & os.O_TRUNC:
                os.ftruncate(fd, 0)
        except BaseException:
            os.close(fd)
            raise
        return fd

    return open(filename, mode, encoding="utf-8", opener=opener)


class templates:

    def list_templates():
        """Return the available template files."""
        with os.scandir(Path(templates_dir.__file__).parent) as entries:
            return {
                entry.name: entry.name
                for entry in sorted(entries, key=lambda entry: entry.name)
                if Path(entry.name).suffix.lower() in _TEMPLATE_SUFFIXES
                and entry.is_file(follow_symlinks=False)
                and entry.stat(follow_symlinks=False).st_nlink == 1
            }

    def import_config(filename):
        """Create a data that can be used as config in localtuya."""
        with _open_template(filename, "r") as conf_file:
            try:
                config = safe_load(conf_file)
            except YAMLError as exc:
                raise ValueError("Template contains invalid YAML") from exc
        if not isinstance(config, list) or not config:
            raise ValueError("No entities found in the template")
        entities = []
        for cfg in config:
            if not isinstance(cfg, dict) or len(cfg) != 1:
                raise ValueError("Each template entity must specify one platform")
            ((platform, values),) = cfg.items()
            if not isinstance(platform, str) or not isinstance(values, dict):
                raise ValueError(
                    "Each template platform must have a mapping of settings"
                )
            ent = {
                str(key): (
                    value
                    if isinstance(value, (bool, float, dict, list))
                    else str(value)
                )
                for key, value in values.items()
            }
            ent[CONF_PLATFORM] = platform
            entities.append(ent)
        return entities

    def export_config(config: dict, config_name: str):
        """Create a YAML template from a LocalTuya device configuration."""
        export_config = []
        for cfg in config[CONF_ENTITIES]:
            entity = {
                key: value.value if isinstance(value, Enum) else value
                for key, value in cfg.items()
            }
            export_config.append({entity[CONF_PLATFORM]: entity})
        filename = config_name.replace(" ", "_")
        if Path(filename).suffix.lower() not in _TEMPLATE_SUFFIXES:
            filename += ".yaml"
        yaml = dump(export_config)
        with _open_template(filename, "w") as conf_file:
            conf_file.write(yaml)


################################
##       config flows         ##
################################

from ..const import CONF_LOCAL_KEY, CONF_NODE_ID

GATEWAY = NamedTuple("Gateway", [("id", str), ("data", dict)])


def get_gateway_by_deviceid(device_id: str, cloud_data: dict) -> GATEWAY:
    """Return the gateway (id, data) of the sub-deviceID if existed in cloud_data."""

    if sub_device := cloud_data.get(device_id):
        for dev_id, dev_data in cloud_data.items():
            # Get gateway Assuming the LocalKey is the same gateway LocalKey!
            if (
                dev_id != device_id
                and not dev_data.get(CONF_NODE_ID)
                and dev_data.get(CONF_LOCAL_KEY) == sub_device.get(CONF_LOCAL_KEY)
            ):
                return GATEWAY(dev_id, dev_data)


###############################
#    Auto configure device    #
###############################
from .ha_entities import gen_localtuya_entities
