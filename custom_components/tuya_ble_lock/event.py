"""Event platform: one entity recording every lock event (unlock, alarm)."""

from __future__ import annotations

from homeassistant.components.event import EventEntity
from homeassistant.core import callback

from .entity import TuyaBLELockEntity
from .models import TuyaBLELockData

EVENT_TYPES = ["code", "temporary_code", "dynamic_code", "bluetooth", "remote", "alarm"]


async def async_setup_entry(hass, entry, async_add_entities):
    data: TuyaBLELockData = entry.runtime_data
    async_add_entities(
        TuyaBLELockActivity(coordinator, entry)
        for coordinator in data.coordinators.values()
        if (coordinator.profile or {}).get("product_id") == "7cj3lrfp"
    )


class TuyaBLELockActivity(TuyaBLELockEntity, EventEntity):
    """Lock activity: each unlock or alarm reported by the lock."""

    _attr_name = "Lock activity"
    _attr_icon = "mdi:history"
    _attr_event_types = EVENT_TYPES

    @property
    def unique_id(self):
        return f"{self._mac}_activity"

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self.coordinator.async_add_event_listener(self._on_event))

    @callback
    def _on_event(self, event: dict) -> None:
        self._trigger_event(
            event["method"],
            {
                "code": event["name"],
                "hw_id": event["value"],
                "time": event["time"],
            },
        )
        self.async_write_ha_state()

    @callback
    def _handle_coordinator_update(self) -> None:
        # State only changes when an event is triggered.
        return
