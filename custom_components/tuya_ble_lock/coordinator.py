"""DataUpdateCoordinator for Tuya BLE lock."""

from __future__ import annotations

import asyncio
from collections import deque
import logging
import random
import struct
import time
from datetime import timedelta
from typing import Any, Callable

from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import HomeAssistant, callback
from homeassistant.config_entries import ConfigEntry
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from . import nedis_unlock
from .const import (
    DOMAIN,
    CONF_TUYA_COUNTRY,
    CONF_TUYA_EMAIL,
    CONF_TUYA_PASSWORD,
    CONF_TUYA_REGION,
    SEC_SESSION_KEY,
    CMD_RECV_DP_TIME,
)
from .device_profiles import parse_dp_value

_LOGGER = logging.getLogger(__name__)

EVENT_LOG_SIZE = 50

# DPs the lock reports with a timestamp (0x8003) when something happens.
EVENT_DPS = {
    13: "code",            # unlock_password: hardware ID of the PIN
    14: "dynamic_code",    # unlock_dynamic
    19: "bluetooth",       # unlock_ble: Bluetooth user ID
    21: "alarm",           # alarm_lock
    55: "temporary_code",  # unlock_temporary: hardware ID of the temporary code
    62: "remote",          # unlock_phone_remote
}

# Check code — SYD8811 does NOT validate, H8 Pro rejects all-zeros.
DEFAULT_CHECK_CODE = b"12345678"

# Keep BLE connection alive for this long after last operation
IDLE_DISCONNECT_SECONDS = 60

# Cooldown: don't retry connection if last failure was within this window
CONNECT_COOLDOWN_SECONDS = 600  # 10 minutes


class TuyaBLELockCoordinator(DataUpdateCoordinator):
    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        mac: str,
        device_name: str,
        device_data: dict,
        ble_device,
        session,
        profile: dict,
    ):
        super().__init__(
            hass,
            _LOGGER,
            name=f"Tuya BLE Lock {device_name}",
            update_interval=timedelta(hours=12),
        )
        self._entry = entry
        self._mac = mac
        self._device_name = device_name
        self._device_data = device_data
        self._session = session
        self._ble_device = ble_device
        self._op_lock = asyncio.Lock()
        self._profile = profile
        self._idle_timer: asyncio.TimerHandle | None = None
        self._listener_task: asyncio.Task | None = None
        self._persistent_connection: bool = False
        self._keepalive_task: asyncio.Task | None = None
        self._last_connect_failure: float = 0.0  # monotonic timestamp
        self._stopping: bool = False

        # Listen for HA shutdown to cancel background tasks
        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, self._on_ha_stop)

        # Last time the latch was released (DP47 motor state -> true).
        self.last_opened = None
        # Last timestamped event reported by the lock (unlock method, code...).
        self.last_event: dict | None = None
        self._seen_events: deque = deque(maxlen=200)
        # Recent lock events (oldest first) and entities listening for new ones.
        self.event_log: deque = deque(maxlen=EVENT_LOG_SIZE)
        self._event_listeners: list = []
        # Read the lock's stored history (DP69) and acknowledge events.
        self._read_history = False
        self._history_task: asyncio.Task | None = None

        # Build state dict from profile's state_map
        self.state: dict[str, Any] = {}
        for dp_str, mapping in profile.get("state_map", {}).items():
            key = mapping.get("key", "")
            if key and key != "_ignore" and key not in self.state:
                self.state[key] = None

        # Register push callback so DP reports update state in real-time
        self._session.set_dp_report_callback(self._process_dp_reports)

    @property
    def mac(self) -> str:
        return self._mac

    @property
    def device_name(self) -> str:
        return self._device_name

    @property
    def device_data(self) -> dict:
        return self._device_data

    @property
    def profile(self) -> dict:
        return self._profile

    def _process_dp_reports(self, dps: list[dict]) -> None:
        """Update state from DP reports using profile's state_map."""
        _LOGGER.debug("Processing %d DPs: %s", len(dps),
                        [(dp["id"], "<redacted>" if dp["id"] == 71 else dp["raw"].hex()) for dp in dps])
        state_map = self._profile.get("state_map", {})
        changed = False
        for dp in dps:
            if dp.get("ts") is not None and dp["id"] in EVENT_DPS:
                self._handle_lock_event(dp)
                changed = True
            if (
                self._session.is_nedis
                and dp["id"] == nedis_unlock.DP_BLE_UNLOCK_CHECK
                and len(dp["raw"]) >= nedis_unlock.DP71_LEN
            ):
                self._remember_unlock_check(dp["raw"])
            dp_id_str = str(dp["id"])
            mapping = state_map.get(dp_id_str)
            if not mapping:
                continue
            key = mapping.get("key", "")
            parse_type = mapping.get("parse", "raw_byte")
            if not key or key == "_ignore" or parse_type == "ignore":
                continue
            new_val = parse_dp_value(dp["raw"], parse_type)
            if key == "motor_state" and new_val is True and self.state.get(key) is not True:
                self.last_opened = dt_util.utcnow()
            if self.state.get(key) != new_val:
                self.state[key] = new_val
                changed = True
        if changed:
            self.async_set_updated_data(self.state)

    # ---------- timestamped lock events (0x8003) ----------

    def _handle_lock_event(self, dp: dict) -> None:
        """Record an unlock/alarm event reported with its own timestamp."""
        key = (dp["id"], bytes(dp["raw"]), dp["ts"])
        if key in self._seen_events:
            return  # the lock may resend an event it considers unacknowledged
        self._seen_events.append(key)
        method = EVENT_DPS[dp["id"]]
        value = int.from_bytes(dp["raw"], "big") if dp["raw"] else None
        when = dt_util.utc_from_timestamp(dp["ts"])
        name = None
        store = self.hass.data.get(DOMAIN, {}).get("credential_store")
        if store is not None and value is not None:
            if method == "code":
                name = next((c.name for c in store.get_credentials_for_lock(self._mac)
                             if c.hw_id == value), None)
            elif method == "temporary_code":
                name = next((t.name for t in store.get_temp_passwords_for_lock(self._mac)
                             if t.hw_id == value), None)
        event = {
            "method": method,
            "dp": dp["id"],
            "value": value,
            "name": name,
            "time": when.isoformat(),
        }
        _LOGGER.info("Lock event from %s: %s", self._mac, event)
        if method != "alarm" and (self.last_opened is None or when > self.last_opened):
            self.last_opened = when
        # History is replayed oldest first: keep the most recent as last_event.
        if self.last_event is None or event["time"] >= self.last_event["time"]:
            self.last_event = event
        self.event_log.append(event)
        for listener in list(self._event_listeners):
            listener(event)
        self.hass.bus.async_fire(
            f"{DOMAIN}_event", {"mac": self._mac, "device_name": self._device_name, **event},
        )

    @callback
    def async_add_event_listener(self, listener) -> Callable[[], None]:
        """Call ``listener(event)`` for each new lock event; returns an unsubscribe."""
        self._event_listeners.append(listener)

        @callback
        def _remove() -> None:
            if listener in self._event_listeners:
                self._event_listeners.remove(listener)

        return _remove

    # ---------- DP71 ble_unlock_check (Nedis) ----------

    def _remember_unlock_check(self, raw: bytes) -> None:
        """Persist the latest DP71 report: it is the template for the next unlock."""
        value = nedis_unlock.encode_check(raw[: nedis_unlock.DP71_LEN])
        if self._device_data.get("ble_unlock_check") == value:
            return
        self._device_data["ble_unlock_check"] = value
        _LOGGER.debug("DP71 template updated from lock report")
        runtime = getattr(self._entry, "runtime_data", None)
        if runtime is not None:
            self.hass.async_create_task(runtime.device_store.async_save())

    async def _async_get_unlock_check(self) -> bytes:
        """Return the DP71 template: stored value, nedis_keys.json, then cloud."""
        value = self._device_data.get("ble_unlock_check")
        if not value:
            try:
                cfg = await self._session._nedis_config()
                value = cfg.get("ble_unlock_check")
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("nedis_keys.json has no usable ble_unlock_check: %s", exc)
        if not value:
            value = await self._async_fetch_unlock_check_from_cloud()
        try:
            check = nedis_unlock.decode_check(value)
        except nedis_unlock.Dp71Error as exc:
            raise HomeAssistantError(
                f"Nedis: {exc}. Add \"ble_unlock_check\" (Tuya cloud status of DP71) "
                "to nedis_keys.json, or open the box once from the Tuya app."
            ) from exc
        if self._device_data.get("ble_unlock_check") != nedis_unlock.encode_check(check):
            self._remember_unlock_check(check)
        return check

    async def _async_fetch_unlock_check_from_cloud(self) -> str:
        creds = self._entry.data
        if not creds.get(CONF_TUYA_EMAIL) or not creds.get(CONF_TUYA_PASSWORD):
            return ""
        from .tuya_cloud import async_fetch_device_dps

        try:
            dps = await async_fetch_device_dps(
                self.hass,
                creds[CONF_TUYA_EMAIL],
                creds[CONF_TUYA_PASSWORD],
                creds.get(CONF_TUYA_COUNTRY, ""),
                creds.get(CONF_TUYA_REGION, ""),
                self._mac,
            )
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("Nedis: could not read DP71 from Tuya cloud: %s", exc)
            return ""
        value = dps.get(str(nedis_unlock.DP_BLE_UNLOCK_CHECK)) or ""
        if not value:
            _LOGGER.warning("Nedis: Tuya cloud has no DP71 (ble_unlock_check) value for %s", self._mac)
        return str(value)

    async def _async_nedis_dp71(self, action: int) -> None:
        """Send a verified DP71 command and check the lock's return value."""
        check = await self._async_get_unlock_check()
        async with self._op_lock:
            await self._async_ensure_connected()
            request = nedis_unlock.build_request(check, action)
            _LOGGER.debug("Nedis: sending DP71 action=%d (%d bytes)", action, len(request))
            reply = await self._session.async_send_dp(
                nedis_unlock.DP_BLE_UNLOCK_CHECK, 0, request,
            )
            if reply is None:
                # The DP71 report can arrive after the motor cycle.
                extra = await self._session._collect(timeout=5.0)
                self._session._dispatch_dp_reports(extra)
                for frame in extra:
                    for dp in self._session._extract_dps_from_frame(frame):
                        if dp["id"] == nedis_unlock.DP_BLE_UNLOCK_CHECK:
                            reply = dp
            self._reset_idle_timer()
        if reply is None:
            raise HomeAssistantError("Nedis: no DP71 confirmation received from the lock")
        try:
            code = nedis_unlock.parse_reply(reply["raw"], request)
        except nedis_unlock.Dp71Error as exc:
            raise HomeAssistantError(f"Nedis: {exc}") from exc
        if code != 0:
            raise HomeAssistantError(
                f"Nedis: lock refused the command ({nedis_unlock.result_message(code)})"
            )
        _LOGGER.info("Nedis: DP71 action=%d confirmed by the lock", action)
        self.async_set_updated_data(self.state)

    async def async_dp_exchange(
        self,
        dp_id: int,
        payload: bytes,
        is_final=None,
        timeout: float = 10.0,
    ) -> list[bytes]:
        """Write a RAW DP and return every value the lock reports for it.

        Collects reports until ``is_final(raw)`` is true for one of them
        (or the first report when ``is_final`` is None), or until timeout.
        """
        if is_final is None:
            is_final = lambda _raw: True  # noqa: E731
        session = self._session
        values: list[bytes] = []

        def _take(frames: list[dict]) -> None:
            for frame in frames:
                for dp in session._extract_dps_from_frame(frame):
                    if dp["id"] == dp_id:
                        values.append(dp["raw"])

        async with self._op_lock:
            await self._async_ensure_connected()
            cmd, data = session._build_dp_payload(dp_id, 0, payload)
            frames = await session._send_recv(cmd, data, SEC_SESSION_KEY)
            await session._handle_time_requests(frames)
            session._dispatch_dp_reports(frames)
            _take(frames)
            deadline = time.monotonic() + timeout
            while not any(is_final(v) for v in values) and time.monotonic() < deadline:
                extra = await session._collect(timeout=min(2.0, max(0.2, deadline - time.monotonic())))
                session._dispatch_dp_reports(extra)
                _take(extra)
            self._reset_idle_timer()
        _LOGGER.debug("DP%d exchange: %d report(s)", dp_id, len(values))
        return values

    def _reset_idle_timer(self) -> None:
        """Reset the idle disconnect timer. Call after every operation."""
        if self._idle_timer is not None:
            self._idle_timer.cancel()
            self._idle_timer = None
        if not self._persistent_connection:
            loop = self.hass.loop
            self._idle_timer = loop.call_later(
                IDLE_DISCONNECT_SECONDS, lambda: asyncio.ensure_future(self._idle_disconnect())
            )
        # Start background listener if not already running
        self._start_listener()

    def _start_listener(self) -> None:
        """Start background task that processes incoming BLE notifications."""
        if self._listener_task and not self._listener_task.done():
            return
        self._listener_task = self.hass.async_create_task(self._notification_listener())

    async def _notification_listener(self) -> None:
        """Periodically drain notification buffer while BLE is connected.

        This catches unsolicited DP pushes (auto-lock motor_state, physical
        lock/unlock events, etc.) that arrive between explicit operations.
        """
        _LOGGER.debug("Notification listener started")
        try:
            while self._session.is_connected:
                await asyncio.sleep(2.0)
                if not self._session.is_connected:
                    break
                # Only drain if no operation is in progress (don't steal their data)
                if self._op_lock.locked():
                    continue
                if self._session._notif_buf:
                    async with self._session._lock:
                        raw = list(self._session._notif_buf)
                        self._session._notif_buf.clear()
                    if raw:
                        from .ble_protocol import parse_frames
                        frames = parse_frames(self._session._keys, raw)
                        await self._session._handle_time_requests(frames)
                        if frames:
                            _LOGGER.debug("Listener: %d frames from %d notifications",
                                            len(frames), len(raw))
                            self._session._dispatch_dp_reports(frames)
        except Exception as exc:
            _LOGGER.debug("Notification listener error: %s", exc)
        _LOGGER.debug("Notification listener stopped")

    async def _idle_disconnect(self) -> None:
        """Disconnect after idle timeout."""
        self._idle_timer = None
        if self._persistent_connection:
            return  # persistent mode — don't disconnect
        if self._session.is_connected:
            _LOGGER.debug("Idle timeout (%ds), disconnecting BLE", IDLE_DISCONNECT_SECONDS)
            await self._session.async_disconnect()
        # Listener will exit on its own when is_connected becomes False

    @property
    def persistent_connection(self) -> bool:
        return self._persistent_connection

    async def _on_ha_stop(self, event) -> None:
        """Cancel background tasks on HA shutdown."""
        self._stopping = True
        self._persistent_connection = False
        if self._keepalive_task and not self._keepalive_task.done():
            self._keepalive_task.cancel()
        if self._idle_timer is not None:
            self._idle_timer.cancel()

    async def async_set_persistent_connection(self, enabled: bool) -> None:
        """Enable or disable persistent BLE connection."""
        self._persistent_connection = enabled
        if enabled:
            # Cancel any pending idle disconnect
            if self._idle_timer is not None:
                self._idle_timer.cancel()
                self._idle_timer = None
            # Start keepalive loop
            self._start_keepalive()
        else:
            # Stop keepalive loop
            if self._keepalive_task and not self._keepalive_task.done():
                self._keepalive_task.cancel()
                self._keepalive_task = None
            # If connected, start idle timer so it disconnects normally
            if self._session.is_connected:
                self._reset_idle_timer()

    def _start_keepalive(self) -> None:
        """Start the keepalive loop that reconnects when BLE drops."""
        if self._keepalive_task and not self._keepalive_task.done():
            return
        # Use background task so it doesn't block HA startup
        self._keepalive_task = self._entry.async_create_background_task(
            self.hass, self._keepalive_loop(),
            f"tuya_ble_lock_keepalive_{self._mac}",
        )

    async def _keepalive_loop(self) -> None:
        """Periodically check connection and reconnect if needed."""
        backoff = 60
        # Stagger startup: wait a random 10-60s before first attempt
        await asyncio.sleep(random.uniform(10, 60))
        _LOGGER.debug("Persistent connection keepalive started for %s", self._mac)
        try:
            while self._persistent_connection and not self._stopping:
                if not self._session.is_connected:
                    _LOGGER.debug("Persistent connection: reconnecting %s...", self._mac)
                    async with self._op_lock:
                        try:
                            await self._async_ensure_connected()
                            await self._fetch_status()
                            self._start_listener()
                            backoff = 60  # reset on success
                        except Exception as exc:
                            _LOGGER.debug("Persistent reconnect failed for %s: %s", self._mac, exc)
                            backoff = min(backoff * 2, 600)  # max 10min
                # Add jitter to prevent thundering herd with multiple devices
                jitter = random.uniform(0.8, 1.2)
                await asyncio.sleep(backoff * jitter)
        except asyncio.CancelledError:
            pass
        _LOGGER.debug("Persistent connection keepalive stopped for %s", self._mac)

    async def _fetch_status(self) -> None:
        """Collect DP reports from the lock. Call while connected.

        CMD_DEVICE_STATUS returns 0 DPs on tested firmwares, so we rely on:
        - Battery trigger DP for devices that need it (SYD8811: DP 69 → DP 520)
        - Passive collect for auto-pushed DPs (H8 Pro pushes DP 8 after commands)
        - State restoration (RestoreEntity) for settings between restarts
        """
        if self._session.is_nedis:
            await self._session.async_query_status()
            return
        battery_cfg = self._profile.get("entities", {}).get("battery_sensor")
        if battery_cfg:
            trigger_dp = battery_cfg.get("trigger_dp")
            trigger_hex = battery_cfg.get("trigger_payload")
            try:
                if trigger_dp and trigger_hex:
                    trigger_payload = bytes.fromhex(trigger_hex)
                    await self._session.async_send_dp_raw(trigger_dp, trigger_payload)
                # Collect any pushed DPs (triggered or auto-pushed after commands)
                extra = await self._session._collect(timeout=3.0)
                _LOGGER.debug("Status collect: %d frames", len(extra))
                self._session._dispatch_dp_reports(extra)
            except Exception as exc:
                _LOGGER.warning("Status fetch failed: %s", exc)

    async def async_one_shot_status(self) -> None:
        """Single-attempt status fetch at startup. No retries."""
        async with self._op_lock:
            try:
                if not await self._session.async_connect_single_attempt():
                    _LOGGER.debug("One-shot status: lock not responding, skipping")
                    return
                self._schedule_history_fetch()
                await self._fetch_status()
                self._reset_idle_timer()
            except Exception as exc:
                _LOGGER.debug("One-shot status failed: %s", exc)
                await self._session.async_disconnect()

    async def _async_update_data(self) -> dict[str, Any]:
        """Connect to the lock and refresh all status DPs."""
        # Skip if we recently failed — don't spam BLE on every 12h poll
        since_fail = time.monotonic() - self._last_connect_failure
        if not self._session.is_connected and since_fail < CONNECT_COOLDOWN_SECONDS:
            _LOGGER.debug(
                "Poll: skipping %s, last connect failed %ds ago (cooldown %ds)",
                self._mac, int(since_fail), CONNECT_COOLDOWN_SECONDS,
            )
            return self.state
        async with self._op_lock:
            try:
                await self._async_ensure_connected()
                await self._fetch_status()
                self._reset_idle_timer()
            except UpdateFailed:
                _LOGGER.debug("Poll: BLE connect failed for %s, returning stale state", self._mac)
            except Exception as exc:
                _LOGGER.debug("Poll error for %s: %s", self._mac, exc)
        return self.state

    async def _async_ensure_connected(self) -> None:
        if not self._session.is_connected:
            if not await self._session.async_connect():
                self._last_connect_failure = time.monotonic()
                raise UpdateFailed("BLE connection to lock failed")
            self._schedule_history_fetch()

    # ---------- lock history (DP69 + acknowledged 0x8003 events) ----------

    @property
    def read_history(self) -> bool:
        return self._read_history

    async def async_set_read_history(self, enabled: bool) -> None:
        self._read_history = enabled
        self._session.ack_time_reports = enabled
        if enabled and self._session.is_connected:
            self._schedule_history_fetch()

    def _schedule_history_fetch(self) -> None:
        if not self._read_history or self._stopping:
            return
        if self._history_task and not self._history_task.done():
            return
        self._history_task = self._entry.async_create_background_task(
            self.hass, self.async_fetch_history(), f"tuya_ble_lock_history_{self._mac}",
        )

    async def async_fetch_history(self) -> int:
        """Ask the lock for its stored events and acknowledge them one by one.

        Acknowledged events are deleted by the lock, so they no longer reach
        the Tuya app. Returns the number of events received.
        """
        session = self._session
        received = 0
        async with self._op_lock:
            if not session.is_connected:
                return 0
            session.ack_time_reports = True
            try:
                cmd, data = session._build_dp_payload(69, 0, b"\x00")
                frames = await session._send_recv(cmd, data, SEC_SESSION_KEY, wait=3.0)
                await session._handle_time_requests(frames)
                session._dispatch_dp_reports(frames)
                received += sum(1 for f in frames if f["cmd"] == CMD_RECV_DP_TIME)
                # The lock sends the next event after each acknowledgement;
                # stop when nothing new arrives for a few seconds.
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    extra = await session._collect(timeout=3.0)
                    session._dispatch_dp_reports(extra)
                    count = sum(1 for f in extra if f["cmd"] == CMD_RECV_DP_TIME)
                    received += count
                    if count == 0:
                        break
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning("History fetch from %s failed: %s", self._mac, exc)
            finally:
                session.ack_time_reports = self._read_history
                self._reset_idle_timer()
        _LOGGER.info("History fetch from %s: %d event(s)", self._mac, received)
        return received

    def _build_unlock_payload(self, action_unlock: bool) -> bytes:
        """Build unlock/lock DP RAW payload.

        Format (19 bytes, standard Tuya BLE lock):
          [00 01]       version (2B)
          [ff ff]       member_id (2B, 0xFFFF = admin)
          [8B ASCII]    check code
          [01/00]       action: 01=unlock, 00=lock
          [4B BE]       Unix timestamp
          [00 00]       padding
        """
        code = (DEFAULT_CHECK_CODE + b"\x00" * 8)[:8]
        ts = int(time.time())
        payload = struct.pack(">HH", 1, 0xFFFF)
        payload += code
        payload += bytes([0x01 if action_unlock else 0x00])
        payload += struct.pack(">I", ts)
        payload += b"\x00\x00"
        return payload

    def _get_unlock_dp(self) -> int:
        """Get the unlock DP ID from profile."""
        lock_cfg = self._profile.get("entities", {}).get("lock", {})
        return lock_cfg.get("unlock_dp", 71)

    async def async_lock(self) -> None:
        if self._session.is_nedis:
            # The key box relocks by itself a few seconds after opening.
            _LOGGER.debug("Nedis: lock request ignored, the box relocks automatically")
            return
        async with self._op_lock:
            await self._async_ensure_connected()
            unlock_dp = self._get_unlock_dp()
            payload = self._build_unlock_payload(action_unlock=False)
            _LOGGER.debug("Sending lock command (DP %d RAW, %d bytes): %s", unlock_dp, len(payload), payload.hex())
            try:
                await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
            except Exception as exc:
                _LOGGER.warning("Lock command failed, reconnecting: %s", exc)
                self._session.is_connected = False
                await self._async_ensure_connected()
                payload = self._build_unlock_payload(action_unlock=False)
                await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_unlock(self) -> None:
        if self._session.is_nedis:
            await self._async_nedis_dp71(nedis_unlock.ACTION_UNLOCK)
            return
        async with self._op_lock:
            await self._async_ensure_connected()
            unlock_dp = self._get_unlock_dp()
            payload = self._build_unlock_payload(action_unlock=True)
            _LOGGER.debug("Sending unlock command (DP %d RAW, %d bytes): %s", unlock_dp, len(payload), payload.hex())
            try:
                await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
            except Exception as exc:
                _LOGGER.warning("Unlock command failed, reconnecting: %s", exc)
                self._session.is_connected = False
                await self._async_ensure_connected()
                payload = self._build_unlock_payload(action_unlock=True)
                await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_set_double_lock(self, enabled: bool) -> None:
        dl_cfg = self._profile.get("entities", {}).get("double_lock_switch")
        if not dl_cfg:
            _LOGGER.warning("Double lock not supported by this device profile")
            return
        dp = dl_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp_bool(dp, enabled)
            self.state["double_lock"] = enabled
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_set_volume(self, volume: int) -> None:
        vol_cfg = self._profile.get("entities", {}).get("volume_select")
        if not vol_cfg:
            _LOGGER.warning("Volume control not supported by this device profile")
            return
        dp = vol_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            reply = await self._session.async_send_dp(dp, 4, bytes([volume]))
            if self._session.is_nedis:
                await self._fetch_status()
                if self.state.get("volume") != volume:
                    raise UpdateFailed("Nedis: volume write not confirmed by device report")
            else:
                self.state["volume"] = volume
                await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_set_passage_mode(self, passage_on: bool) -> None:
        """Toggle passage mode. Inverted from DP 33 (auto_lock).

        passage_on=True  → auto_lock=False → lock stays open
        passage_on=False → auto_lock=True  → lock auto-locks normally
        """
        pm_cfg = self._profile.get("entities", {}).get("passage_mode_switch")
        if not pm_cfg:
            _LOGGER.warning("Passage mode not supported by this device profile")
            return
        dp = pm_cfg["dp"]
        auto_lock_val = not passage_on
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp_bool(dp, auto_lock_val)
            self.state["auto_lock"] = auto_lock_val
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_set_auto_lock_time(self, seconds: int) -> None:
        alt_cfg = self._profile.get("entities", {}).get("auto_lock_time_number")
        if not alt_cfg:
            _LOGGER.warning("Auto-lock time not supported by this device profile")
            return
        dp = alt_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp(dp, 2, struct.pack(">I", seconds))  # type=2 (VALUE)
            self.state["auto_lock_time"] = seconds
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()
