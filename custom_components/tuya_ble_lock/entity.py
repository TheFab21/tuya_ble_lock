"""Base entity class for Tuya BLE lock devices."""

from __future__ import annotations

from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.device_registry import CONNECTION_BLUETOOTH
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN


_SUPPORTS_VIA_DEVICE_ID = "via_device_id" in getattr(DeviceInfo, "__annotations__", {})


class TuyaBLELockEntity(CoordinatorEntity):
    _attr_has_entity_name = True

    def __init__(self, coordinator, entry):
        super().__init__(coordinator)
        self._entry = entry
        self._mac = coordinator.mac

    @property
    def device_info(self) -> DeviceInfo:
        model = "BLE Smart Lock"
        profile = self.coordinator.profile
        if profile:
            model = profile.get("model", model)
        kwargs = {
            "identifiers": {(DOMAIN, self._mac)},
            "name": self.coordinator.device_name,
            "manufacturer": "Tuya",
            "model": model,
            "connections": {(CONNECTION_BLUETOOTH, self._mac)},
        }
        hub_identifier = (DOMAIN, self._entry.entry_id)
        if _SUPPORTS_VIA_DEVICE_ID:
            # Recent Home Assistant: link by registry id (via_device is deprecated).
            registry = dr.async_get(self.hass)
            if hasattr(registry, "async_get_device_by_identifier"):
                hub = registry.async_get_device_by_identifier(
                    hub_identifier, self._entry.entry_id
                )
            else:
                hub = registry.async_get_device(identifiers={hub_identifier})
            if hub is not None:
                kwargs["via_device_id"] = hub.id
        else:
            kwargs["via_device"] = hub_identifier
        return DeviceInfo(**kwargs)

    @property
    def available(self) -> bool:
        return super().available
