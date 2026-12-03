"""Sensor platform for Tuya BLE lock."""

from __future__ import annotations

from homeassistant.components.sensor import SensorEntity, SensorDeviceClass, SensorStateClass
from homeassistant.const import PERCENTAGE
from homeassistant.helpers.entity import EntityCategory
from homeassistant.helpers.restore_state import RestoreEntity
from homeassistant.util import dt as dt_util

from .entity import TuyaBLELockEntity
from .models import TuyaBLELockData

# (device_data key, sensor name suffix, unique_id suffix)
_DIAG_KEYS = [
    ("uuid", "UUID", "uuid"),
    ("login_key", "Login key", "login_key"),
    ("virtual_id", "Virtual ID", "virtual_id"),
    ("auth_key", "Auth key", "auth_key"),
]


async def async_setup_entry(hass, entry, async_add_entities):
    data: TuyaBLELockData = entry.runtime_data
    entities = []
    for mac, coordinator in data.coordinators.items():
        profile = coordinator.profile or {}
        entities_cfg = profile.get("entities", {})
        if "battery_sensor" in entities_cfg:
            entities.append(TuyaBLEBatterySensor(coordinator, entry))
        if profile.get("product_id") == "7cj3lrfp":
            for key, name, labels, enabled in NEDIS_SENSORS:
                entities.append(NedisStatusSensor(coordinator, entry, key, name, labels, enabled))
            entities.append(NedisLastOpenedSensor(coordinator, entry))
            entities.append(NedisLastUnlockSensor(coordinator, entry))
            entities.append(NedisLockLogSensor(coordinator, entry))
            continue  # Do not expose Nedis credentials as sensor states.
        for data_key, name, uid_suffix in _DIAG_KEYS:
            entities.append(TuyaBLEDiagnosticSensor(
                coordinator, entry, data_key, name, uid_suffix,
            ))
    if entities:
        async_add_entities(entities)


BATTERY_STATE_TO_PERCENT = {
    "high": 100,
    "medium": 50,
    "low": 25,
    "exhausted": 5,
}


class TuyaBLEBatterySensor(TuyaBLELockEntity, SensorEntity, RestoreEntity):
    _attr_name = "Battery"
    _attr_device_class = SensorDeviceClass.BATTERY
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT

    @property
    def unique_id(self):
        return f"{self._mac}_battery"

    @property
    def native_value(self) -> int | None:
        pct = self.coordinator.state.get("battery_percent")
        if pct is not None:
            return pct
        state = self.coordinator.state.get("battery_state")
        if state:
            return BATTERY_STATE_TO_PERCENT.get(state)
        return None

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self.coordinator.state.get("battery_percent") is None:
            last = await self.async_get_last_state()
            if last and last.state not in (None, "unknown", "unavailable"):
                try:
                    self.coordinator.state["battery_percent"] = int(float(last.state))
                except (ValueError, TypeError):
                    pass


class TuyaBLEDiagnosticSensor(TuyaBLELockEntity, SensorEntity):
    """Exposes per-device secrets as diagnostic sensors for CLI/API access."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, entry, data_key: str, name: str, uid_suffix: str):
        self._attr_name = name
        self._uid_suffix = uid_suffix
        super().__init__(coordinator, entry)
        self._data_key = data_key

    @property
    def unique_id(self):
        return f"{self._mac}_{self._uid_suffix}"

    @property
    def available(self) -> bool:
        return True

    @property
    def native_value(self) -> str | None:
        return self.coordinator.device_data.get(self._data_key)


# (state key, name, value labels, enabled by default)
# The BTHKB11BK pushes battery (DP8), volume (DP31), motor state (DP47) and
# timestamped unlock events (DP13 code, DP19 Bluetooth). The other DPs were
# never seen, so their sensors are disabled by default.
NEDIS_SENSORS = [
    ("motor_state", "Motor state (raw)", {False: "false", True: "true"}, True),
    ("door_state", "Door state", {0: "unknown", 1: "open", 2: "closed"}, False),
    ("rtc_state", "RTC state", {False: "false", True: "true"}, False),
    ("alarm", "Last alarm", dict(enumerate(["wrong_finger", "wrong_password", "wrong_card", "wrong_face", "tongue_bad", "too_hot", "unclosed_time", "tongue_not_out", "pry", "key_in", "low_battery", "power_off", "shock", "defense"])), True),
    ("password_event", "Last password event", None, True),
    ("dynamic_event", "Last dynamic password event", None, False),
    ("ble_event", "Last Bluetooth event", None, True),
    ("remote_event", "Last remote event", None, False),
]


class NedisStatusSensor(TuyaBLELockEntity, SensorEntity, RestoreEntity):
    """Raw Nedis status DP; keeps its last value across restarts."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, entry, key, name, labels, enabled=True):
        super().__init__(coordinator, entry)
        self._key = key
        self._attr_name = name
        self._labels = labels
        self._attr_entity_registry_enabled_default = enabled
        self._restored = None

    @property
    def unique_id(self):
        return f"{self._mac}_{self._key}"

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last and last.state not in ("unknown", "unavailable"):
            self._restored = last.state

    @property
    def native_value(self):
        value = self.coordinator.state.get(self._key)
        if value is None:
            return self._restored
        if self._labels is None:
            return value
        return self._labels.get(value, f"unknown_{value}")


class NedisLastOpenedSensor(TuyaBLELockEntity, SensorEntity, RestoreEntity):
    """Time the latch was last released (DP47 motor state going to true)."""

    _attr_name = "Last opened"
    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_icon = "mdi:lock-open-variant-outline"

    @property
    def unique_id(self):
        return f"{self._mac}_last_opened"

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self.coordinator.last_opened is None:
            last = await self.async_get_last_state()
            if last and last.state not in ("unknown", "unavailable"):
                self.coordinator.last_opened = dt_util.parse_datetime(last.state)

    @property
    def native_value(self):
        return self.coordinator.last_opened


UNLOCK_METHOD_LABELS = {
    "code": "Code",
    "temporary_code": "Temporary code",
    "dynamic_code": "Dynamic code",
    "bluetooth": "Bluetooth",
    "remote": "Remote",
    "alarm": "Alarm",
}


class NedisLastUnlockSensor(TuyaBLELockEntity, SensorEntity, RestoreEntity):
    """Last unlock event reported by the lock: method, code and real time."""

    _attr_name = "Last unlock"
    _attr_icon = "mdi:account-key"

    def __init__(self, coordinator, entry):
        super().__init__(coordinator, entry)
        self._restored_state = None
        self._restored_attrs: dict = {}

    @property
    def unique_id(self):
        return f"{self._mac}_last_unlock"

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last and last.state not in ("unknown", "unavailable"):
            self._restored_state = last.state
            self._restored_attrs = {
                k: last.attributes.get(k) for k in ("method", "code", "hw_id", "time")
            }

    @property
    def native_value(self):
        event = self.coordinator.last_event
        if event is None:
            return self._restored_state
        label = UNLOCK_METHOD_LABELS.get(event["method"], event["method"])
        if event["method"] in ("code", "temporary_code"):
            label = f"{label} {event['name'] or '#' + str(event['value'])}"
        return label

    @property
    def extra_state_attributes(self):
        event = self.coordinator.last_event
        if event is None:
            return self._restored_attrs
        return {
            "method": event["method"],
            "code": event["name"],
            "hw_id": event["value"],
            "time": event["time"],
        }


class NedisLockLogSensor(TuyaBLELockEntity, SensorEntity, RestoreEntity):
    """Journal of the most recent lock events (newest first) in ``events``."""

    _attr_name = "Lock log"
    _attr_icon = "mdi:format-list-bulleted"
    _unrecorded_attributes = frozenset({"events"})

    @property
    def unique_id(self):
        return f"{self._mac}_lock_log"

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if not self.coordinator.event_log:
            last = await self.async_get_last_state()
            events = (last.attributes.get("events") if last else None) or []
            for event in reversed(events):  # stored newest first
                if isinstance(event, dict) and "time" in event and "method" in event:
                    self.coordinator.event_log.append({
                        "time": event["time"],
                        "method": event["method"],
                        "name": event.get("code"),
                        "value": event.get("hw_id"),
                    })

    def _entries(self) -> list[dict]:
        return [
            {
                "time": e["time"],
                "method": e["method"],
                "label": _event_label(e),
                "code": e.get("name"),
                "hw_id": e.get("value"),
            }
            for e in sorted(self.coordinator.event_log, key=lambda e: e["time"], reverse=True)
        ]

    @property
    def native_value(self):
        entries = self._entries()
        if not entries:
            return None
        return entries[0]["label"]

    @property
    def extra_state_attributes(self):
        return {"events": self._entries()}


def _event_label(event: dict) -> str:
    label = UNLOCK_METHOD_LABELS.get(event["method"], event["method"])
    if event["method"] in ("code", "temporary_code"):
        label = f"{label} {event.get('name') or '#' + str(event.get('value'))}"
    return label
