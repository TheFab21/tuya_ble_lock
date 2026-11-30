"""Service handlers for Tuya BLE lock integration."""

from __future__ import annotations

import logging
import time

import voluptuous as vol

from homeassistant.core import HomeAssistant, ServiceCall, SupportsResponse
from homeassistant.exceptions import HomeAssistantError

from .const import (
    DOMAIN,
    CRED_PASSWORD,
    CRED_FINGERPRINT,
    CRED_CARD,
    STAGE_NAMES,
)
from .credential_store import CredentialStore
from .ble_commands import (
    build_enroll_payload,
    build_delete_payload,
    build_temp_password_payload,
    parse_enroll_response,
    SYNC_MARKER,
)
from .models import TuyaBLELockData
from . import nedis_codes as codes

_LOGGER = logging.getLogger(__name__)

ADD_PIN_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("person"): vol.Any(str, None),
    vol.Optional("member_name"): vol.Any(str, None),
    vol.Required("pin_code"): str,
    vol.Optional("admin", default=False): bool,
})

ADD_FINGERPRINT_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("person"): vol.Any(str, None),
    vol.Optional("member_name"): vol.Any(str, None),
    vol.Optional("admin", default=False): bool,
})

ADD_CARD_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("person"): vol.Any(str, None),
    vol.Optional("member_name"): vol.Any(str, None),
    vol.Optional("admin", default=False): bool,
})

CRED_TYPE_NAMES = {"pin": CRED_PASSWORD, "card": CRED_CARD, "fingerprint": CRED_FINGERPRINT}
CRED_TYPE_LABELS = {CRED_PASSWORD: "pin", CRED_CARD: "card", CRED_FINGERPRINT: "fingerprint", 0x04: "face"}

DELETE_CREDENTIAL_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("credential_id"): str,
    vol.Optional("hw_id"): vol.All(vol.Coerce(int), vol.Range(min=0, max=254)),
    vol.Optional("member_id"): vol.All(vol.Coerce(int), vol.Range(min=1, max=100)),
    vol.Optional("person"): vol.Any(str, None),
    vol.Optional("member_name"): vol.Any(str, None),
    vol.Optional("cred_type"): vol.Any("pin", "card", "fingerprint", None),
})

LIST_CREDENTIALS_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
})

CREATE_TEMP_PASSWORD_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Required("name"): str,
    vol.Required("pin_code"): str,
    vol.Required("effective_time"): str,
    vol.Required("expiry_time"): str,
    vol.Optional("times", default=0): vol.All(vol.Coerce(int), vol.Range(min=0, max=254)),
    vol.Optional("weekdays"): [vol.In(list(codes.WEEKDAY_BITS))],
    vol.Optional("daily_start"): str,
    vol.Optional("daily_end"): str,
})

DELETE_TEMP_PASSWORD_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("password_id"): str,
    vol.Optional("hw_id"): vol.All(vol.Coerce(int), vol.Range(min=0, max=254)),
})

LIST_CODES_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("read_lock", default=True): bool,
    vol.Optional("probe", default=False): bool,
})

# DP54 request variants tried by list_codes(probe=true), to find the one a lock answers.
SYNC_PROBES = {
    "password": bytes([0x01]),
    "password_temp": bytes([0x01, 0xF0]),
    "all_types": bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x09, 0x0A]),
    "fingerprint_password_card": bytes([0x03, 0x01, 0x02]),
    "temp_only": bytes([0xF0]),
    "zero": bytes([0x00]),
}


def _is_std(coordinator, service_name: str) -> bool:
    """True when the profile uses the Tuya standard DP formats for this service."""
    cfg = (coordinator.profile or {}).get("services", {}).get(service_name) or {}
    return cfg.get("format") == "tuya_std"


def _to_ts(value: str) -> int:
    """Parse a service datetime (local time if no zone) to a Unix timestamp."""
    from homeassistant.util import dt as dt_util

    parsed = dt_util.parse_datetime(value)
    if parsed is None:
        raise HomeAssistantError(f"Invalid date/time: {value}")
    # Naive values are taken in the Home Assistant time zone.
    return int(dt_util.as_utc(parsed).timestamp())


def _to_hm(value: str | None, default: tuple[int, int]) -> tuple[int, int]:
    if not value:
        return default
    try:
        hour, minute = (int(x) for x in value.split(":")[:2])
    except ValueError as exc:
        raise HomeAssistantError(f"Invalid time of day: {value}") from exc
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise HomeAssistantError(f"Invalid time of day: {value}")
    return hour, minute


def _fmt_ts(ts: int) -> str:
    from homeassistant.util import dt as dt_util

    return dt_util.as_local(dt_util.utc_from_timestamp(ts)).isoformat()


def _resolve_member_name(hass: HomeAssistant, call_data: dict) -> str:
    """Resolve person entity or member_name to a friendly name."""
    person_entity_id = call_data.get("person")
    if person_entity_id:
        state = hass.states.get(person_entity_id)
        if state:
            return state.name
        return person_entity_id.split(".")[-1].replace("_", " ").title()
    name = call_data.get("member_name")
    if name:
        return name
    return "Member"


def _get_coordinator(hass: HomeAssistant, device_id: str):
    """Resolve device_id to (mac, coordinator).

    Accepts MAC address, HA device registry ID, or config entry ID.
    """
    # Check all coordinators by MAC
    for entry in hass.config_entries.async_entries(DOMAIN):
        rd: TuyaBLELockData | None = getattr(entry, "runtime_data", None)
        if not rd or not rd.coordinators:
            continue
        # Direct MAC match
        mac_upper = device_id.upper()
        if mac_upper in rd.coordinators:
            return mac_upper, rd.coordinators[mac_upper]

    # Try device registry lookup
    from homeassistant.helpers import device_registry as dr
    registry = dr.async_get(hass)
    device = registry.async_get(device_id)
    if device:
        for ident in device.identifiers:
            if ident[0] == DOMAIN:
                mac = ident[1]
                for entry in hass.config_entries.async_entries(DOMAIN):
                    rd = getattr(entry, "runtime_data", None)
                    if rd and mac in rd.coordinators:
                        return mac, rd.coordinators[mac]

    raise HomeAssistantError(
        f"Device not found: '{device_id}'. Use MAC address or HA device ID."
    )


def _get_service_dp(coordinator, service_name: str) -> int | None:
    profile = coordinator.profile or {}
    svc_cfg = profile.get("services", {}).get(service_name)
    if svc_cfg:
        return svc_cfg.get("dp")
    return None


def _get_sync_dp(coordinator, service_name: str) -> int | None:
    profile = coordinator.profile or {}
    svc_cfg = profile.get("services", {}).get(service_name)
    if svc_cfg:
        return svc_cfg.get("sync_dp")
    return None


async def async_register_services(hass: HomeAssistant) -> None:

    async def handle_add_pin(call: ServiceCall) -> None:
        device_ids = call.data["device_id"]
        member_name = _resolve_member_name(hass, call.data)
        pin_code = call.data["pin_code"]
        admin = call.data.get("admin", False)

        if not pin_code.isdigit() or len(pin_code) < 6:
            raise HomeAssistantError("PIN must be at least 6 digits")

        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        member = store.get_member_by_name(member_name)
        if not member:
            member = await store.async_add_member(member_name)

        if not isinstance(device_ids, list):
            device_ids = [device_ids]
        for device_id in device_ids:
            mac, coordinator = _get_coordinator(hass, device_id)
            dp_create = _get_service_dp(coordinator, "add_pin")
            if dp_create is None:
                raise HomeAssistantError("add_pin service not supported by this device profile")
            if _is_std(coordinator, "add_pin"):
                await _async_std_add_pin(store, mac, coordinator, dp_create,
                                         member, member_name, pin_code, admin)
                continue
            try:
                await coordinator._async_ensure_connected()
                pin_bytes = [int(d) for d in pin_code]
                payload = build_enroll_payload(
                    CRED_PASSWORD, member.member_id, admin=admin, password_digits=pin_bytes
                )
                result = await coordinator._session.async_send_dp_raw(
                    dp_create, payload
                )
                if result:
                    resp = parse_enroll_response(result["raw"])
                    if resp.get("stage") == "COMPLETE" and resp.get("result") == "OK":
                        await store.async_add_credential(
                            member_id=member.member_id,
                            lock_entry_id=mac,
                            cred_type=CRED_PASSWORD,
                            hw_id=resp.get("hw_id", 0),
                            name=f"{member_name} PIN",
                        )
                    else:
                        raise HomeAssistantError(f"PIN enrollment failed: {resp}")
                else:
                    raise HomeAssistantError("No response from lock during PIN enrollment")
            finally:
                await coordinator._session.async_disconnect()

    async def handle_add_fingerprint(call: ServiceCall) -> None:
        device_id = call.data["device_id"]
        member_name = _resolve_member_name(hass, call.data)
        admin = call.data.get("admin", False)

        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        member = store.get_member_by_name(member_name)
        if not member:
            member = await store.async_add_member(member_name)

        mac, coordinator = _get_coordinator(hass, device_id)
        dp_create = _get_service_dp(coordinator, "add_fingerprint")
        if dp_create is None:
            raise HomeAssistantError("add_fingerprint service not supported by this device profile")
        sync_dp = _get_sync_dp(coordinator, "add_fingerprint")
        try:
            await coordinator._async_ensure_connected()

            if sync_dp:
                await coordinator._session.async_send_dp_raw(sync_dp, SYNC_MARKER)

            payload = build_enroll_payload(CRED_FINGERPRINT, member.member_id, admin=admin)
            results = await coordinator._session.async_send_dp_raw_long(
                dp_create, payload, timeout=60.0
            )

            for dp in results:
                if dp["id"] == dp_create and dp["type"] == 0 and len(dp["raw"]) >= 7:
                    resp = parse_enroll_response(dp["raw"])
                    if resp.get("stage") == "COMPLETE" and resp.get("result") == "OK":
                        await store.async_add_credential(
                            member_id=member.member_id,
                            lock_entry_id=mac,
                            cred_type=CRED_FINGERPRINT,
                            hw_id=resp.get("hw_id", 0),
                            name=f"{member_name} Fingerprint",
                        )
                        return
                    elif resp.get("stage") in ("FAILED", "CANCELLED"):
                        raise HomeAssistantError(f"Fingerprint enrollment failed: {resp}")

            raise HomeAssistantError("Fingerprint enrollment timed out (no completion in 60s)")
        finally:
            await coordinator._session.async_disconnect()

    async def handle_add_card(call: ServiceCall) -> None:
        device_id = call.data["device_id"]
        member_name = _resolve_member_name(hass, call.data)
        admin = call.data.get("admin", False)

        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        member = store.get_member_by_name(member_name)
        if not member:
            member = await store.async_add_member(member_name)

        mac, coordinator = _get_coordinator(hass, device_id)
        dp_create = _get_service_dp(coordinator, "add_card")
        if dp_create is None:
            raise HomeAssistantError("add_card service not supported by this device profile")
        sync_dp = _get_sync_dp(coordinator, "add_card")
        try:
            await coordinator._async_ensure_connected()

            if sync_dp:
                await coordinator._session.async_send_dp_raw(sync_dp, SYNC_MARKER)

            payload = build_enroll_payload(CRED_CARD, member.member_id, admin=admin)
            results = await coordinator._session.async_send_dp_raw_long(
                dp_create, payload, timeout=30.0
            )

            for dp in results:
                if dp["id"] == dp_create and dp["type"] == 0 and len(dp["raw"]) >= 7:
                    resp = parse_enroll_response(dp["raw"])
                    if resp.get("stage") == "COMPLETE" and resp.get("result") == "OK":
                        await store.async_add_credential(
                            member_id=member.member_id,
                            lock_entry_id=mac,
                            cred_type=CRED_CARD,
                            hw_id=resp.get("hw_id", 0),
                            name=f"{member_name} Card",
                        )
                        return
                    elif resp.get("stage") in ("FAILED", "CANCELLED"):
                        raise HomeAssistantError(f"Card enrollment failed: {resp}")

            raise HomeAssistantError("Card enrollment timed out (no completion in 30s)")
        finally:
            await coordinator._session.async_disconnect()

    async def handle_delete_credential(call: ServiceCall) -> None:
        device_id = call.data["device_id"]
        credential_id = call.data.get("credential_id")

        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        mac, coordinator = _get_coordinator(hass, device_id)
        dp_delete = _get_service_dp(coordinator, "delete_credential")
        if dp_delete is None:
            raise HomeAssistantError("delete_credential service not supported by this device profile")

        if call.data.get("hw_id") is not None:
            if not _is_std(coordinator, "delete_credential"):
                raise HomeAssistantError("Deleting by hw_id is not supported by this device profile")
            await _async_std_delete_pin(
                coordinator, dp_delete, call.data.get("member_id", 1), call.data["hw_id"],
            )
            for cid, c in list(store._data["credentials"].items()):
                if c["lock_entry_id"] == mac and c["hw_id"] == call.data["hw_id"]:
                    await store.async_delete_credential(cid)
            return

        if credential_id:
            cred_data = store._data["credentials"].get(credential_id)
            if not cred_data:
                raise HomeAssistantError(f"Credential '{credential_id}' not found")
            creds_to_delete = [(credential_id, cred_data)]
        else:
            member_name = _resolve_member_name(hass, call.data)
            member = store.get_member_by_name(member_name)
            if not member:
                raise HomeAssistantError(f"Member '{member_name}' not found")

            cred_type_filter = None
            if call.data.get("cred_type"):
                cred_type_filter = CRED_TYPE_NAMES[call.data["cred_type"]]

            creds_to_delete = [
                (cid, c) for cid, c in store._data["credentials"].items()
                if c["member_id"] == member.member_id
                and c["lock_entry_id"] == mac
                and (cred_type_filter is None or c["cred_type"] == cred_type_filter)
            ]
            if not creds_to_delete:
                ctype = call.data.get("cred_type", "any")
                raise HomeAssistantError(
                    f"No {ctype} credentials found for '{member_name}' on this lock"
                )

        if _is_std(coordinator, "delete_credential"):
            for cid, cred_data in creds_to_delete:
                await _async_std_delete_pin(
                    coordinator, dp_delete, cred_data["member_id"], cred_data["hw_id"],
                )
                await store.async_delete_credential(cid)
            return

        try:
            await coordinator._async_ensure_connected()

            for cid, cred_data in creds_to_delete:
                delete_payload = build_delete_payload(
                    cred_type=cred_data["cred_type"],
                    member_id=cred_data["member_id"],
                    hw_id=cred_data["hw_id"],
                )
                result = await coordinator._session.async_send_dp_raw(
                    dp_delete, delete_payload
                )
                _LOGGER.info("Delete credential %s result: %s", cred_data.get("name", cid), result)
                await store.async_delete_credential(cid)
        finally:
            await coordinator._session.async_disconnect()

    async def handle_create_temp_password(call: ServiceCall) -> None:
        device_id = call.data["device_id"]
        name = call.data["name"]
        pin_code = call.data["pin_code"]
        effective_time = call.data["effective_time"]
        expiry_time = call.data["expiry_time"]

        if not pin_code.isdigit() or len(pin_code) < 6:
            raise HomeAssistantError("PIN must be at least 6 digits")

        mac, coordinator = _get_coordinator(hass, device_id)
        dp_temp = _get_service_dp(coordinator, "create_temp_password")
        if dp_temp is None:
            raise HomeAssistantError("create_temp_password service not supported by this device profile")
        if _is_std(coordinator, "create_temp_password"):
            return await _async_std_create_temp(hass, call, mac, coordinator, dp_temp)
        try:
            await coordinator._async_ensure_connected()

            store: CredentialStore = hass.data[DOMAIN]["credential_store"]

            from datetime import datetime
            eff_ts = int(datetime.fromisoformat(effective_time).timestamp())
            exp_ts = int(datetime.fromisoformat(expiry_time).timestamp())

            pin_bytes = [int(d) for d in pin_code]
            payload = build_temp_password_payload(pin_bytes, name, eff_ts, exp_ts)
            result = await coordinator._session.async_send_dp_raw(
                dp_temp, payload
            )
            if result:
                await store.async_add_temp_password(
                    lock_entry_id=mac,
                    name=name,
                    effective=eff_ts,
                    expiry=exp_ts,
                )
            else:
                raise HomeAssistantError("No response from lock for temp password creation")
        finally:
            await coordinator._session.async_disconnect()

    async def handle_list_credentials(call: ServiceCall):
        device_id = call.data["device_id"]
        mac, coordinator = _get_coordinator(hass, device_id)
        store: CredentialStore = hass.data[DOMAIN]["credential_store"]

        creds = store.get_credentials_for_lock(mac)
        members = {m.member_id: m.name for m in store.get_members()}

        result = []
        for c in creds:
            result.append({
                "credential_id": c.credential_id,
                "member": members.get(c.member_id, f"member_{c.member_id}"),
                "type": CRED_TYPE_LABELS.get(c.cred_type, f"unknown_{c.cred_type}"),
                "name": c.name,
                "hw_id": c.hw_id,
            })
        return {"credentials": result}

    async def handle_delete_temp_password(call: ServiceCall) -> None:
        mac, coordinator = _get_coordinator(hass, call.data["device_id"])
        dp = _get_service_dp(coordinator, "delete_temp_password")
        if dp is None:
            raise HomeAssistantError("delete_temp_password service not supported by this device profile")
        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        records = store.get_temp_passwords_for_lock(mac)
        password_id = call.data.get("password_id")
        hw_id = call.data.get("hw_id")
        if password_id:
            rec = next((r for r in records if r.password_id == password_id), None)
            if rec is None:
                raise HomeAssistantError(f"Temporary password '{password_id}' not found")
            hw_id = rec.hw_id
        if hw_id is None or hw_id < 0:
            raise HomeAssistantError("Give password_id (from list_codes) or hw_id")
        values = await coordinator.async_dp_exchange(dp, codes.build_temp_delete(hw_id))
        replies = [codes.parse_hw_result(v) for v in values if len(v) >= 2]
        reply = next((r for r in replies if r[0] == hw_id), replies[0] if replies else None)
        if reply is None:
            raise HomeAssistantError("No response from lock for temporary password deletion")
        if reply[1] not in (0x00, 0x02):
            raise HomeAssistantError(
                f"Lock refused deletion: {codes.TEMP_DELETE_RESULTS.get(reply[1], hex(reply[1]))}"
            )
        for rec in records:
            if rec.hw_id == hw_id:
                await store.async_delete_temp_password(rec.password_id)

    async def handle_list_codes(call: ServiceCall):
        mac, coordinator = _get_coordinator(hass, call.data["device_id"])
        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        members = {m.member_id: m.name for m in store.get_members()}
        pins = [
            {
                "credential_id": c.credential_id,
                "name": c.name,
                "member": members.get(c.member_id, f"member_{c.member_id}"),
                "member_id": c.member_id,
                "type": CRED_TYPE_LABELS.get(c.cred_type, f"unknown_{c.cred_type}"),
                "hw_id": c.hw_id,
            }
            for c in store.get_credentials_for_lock(mac)
        ]
        now = time.time()
        temps = [
            {
                "password_id": p.password_id,
                "name": p.name,
                "hw_id": p.hw_id,
                "start": _fmt_ts(p.effective_ts),
                "end": _fmt_ts(p.expiry_ts),
                "times": p.times or "unlimited",
                "expired": p.expiry_ts < now,
            }
            for p in store.get_temp_passwords_for_lock(mac)
        ]
        result: dict = {"pin_codes": pins, "temporary_codes": temps}
        dp_sync = _get_service_dp(coordinator, "sync_codes")
        if call.data.get("probe") and dp_sync is not None:
            probes = {}
            for label, request in SYNC_PROBES.items():
                try:
                    values = await coordinator.async_dp_exchange(
                        dp_sync, request, is_final=codes.sync_is_final, timeout=8.0,
                    )
                    probes[label] = {
                        "request": request.hex(),
                        "reports": [v.hex() for v in values],
                    }
                except Exception as exc:  # noqa: BLE001
                    probes[label] = {"request": request.hex(), "error": str(exc)}
            _LOGGER.info("DP54 probe for %s: %s", mac, probes)
            result["lock_sync_probe"] = probes
        elif call.data.get("read_lock", True) and dp_sync is not None:
            # The Nedis answers only when asked for PINs alone (request "01").
            values = await coordinator.async_dp_exchange(
                dp_sync,
                codes.build_sync_request((codes.TYPE_PASSWORD,)),
                is_final=codes.sync_is_final,
                timeout=10.0,
            )
            sync = codes.parse_sync(values)
            names = {(p["hw_id"], p["member_id"]): p for p in pins}
            lock_codes = []
            for entry in codes.decode_sync_entries(sync.packets):
                known = names.get((entry["hw_id"], entry["member_id"]))
                entry["name"] = known["name"] if known else None
                entry["created_in"] = "home_assistant" if known else "tuya_app_or_keypad"
                lock_codes.append(entry)
            result["lock_codes"] = lock_codes
            result["lock_sync"] = {
                "finished": sync.finished,
                "packets": [p.hex() for p in sync.packets],
            }
            _LOGGER.info("DP54 sync from %s: %s", mac, result["lock_sync"])
        return result

    hass.services.async_register(DOMAIN, "add_pin", handle_add_pin, schema=ADD_PIN_SCHEMA)
    hass.services.async_register(DOMAIN, "add_fingerprint", handle_add_fingerprint, schema=ADD_FINGERPRINT_SCHEMA)
    hass.services.async_register(DOMAIN, "add_card", handle_add_card, schema=ADD_CARD_SCHEMA)
    hass.services.async_register(DOMAIN, "delete_credential", handle_delete_credential, schema=DELETE_CREDENTIAL_SCHEMA)
    hass.services.async_register(DOMAIN, "list_credentials", handle_list_credentials, schema=LIST_CREDENTIALS_SCHEMA, supports_response=SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "create_temp_password", handle_create_temp_password, schema=CREATE_TEMP_PASSWORD_SCHEMA, supports_response=SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "delete_temp_password", handle_delete_temp_password, schema=DELETE_TEMP_PASSWORD_SCHEMA)
    hass.services.async_register(DOMAIN, "list_codes", handle_list_codes, schema=LIST_CODES_SCHEMA, supports_response=SupportsResponse.ONLY)


# ---------- Tuya standard DP formats (Nedis key box) ----------

async def _async_std_add_pin(store, mac, coordinator, dp, member, member_name, pin_code, admin) -> None:
    try:
        payload = codes.build_pin_create(member.member_id, pin_code, admin=admin)
    except codes.CodeError as exc:
        raise HomeAssistantError(str(exc)) from exc

    def _final(raw: bytes) -> bool:
        return len(raw) >= 7 and raw[1] in (codes.STAGE_DONE, codes.STAGE_FAILED, codes.STAGE_CANCEL)

    values = await coordinator.async_dp_exchange(dp, payload, is_final=_final, timeout=10.0)
    replies = [codes.parse_pin_create(v) for v in values if len(v) >= 7]
    reply = next((r for r in replies if r.done), None)
    if reply is None:
        raise HomeAssistantError("No completion from lock for PIN creation")
    if not reply.ok:
        raise HomeAssistantError(
            f"Lock refused PIN creation (stage 0x{reply.stage:02x}, result 0x{reply.result:02x})"
        )
    await store.async_add_credential(
        member_id=member.member_id,
        lock_entry_id=mac,
        cred_type=CRED_PASSWORD,
        hw_id=reply.hw_id,
        name=f"{member_name} PIN",
    )


async def _async_std_delete_pin(coordinator, dp, member_id: int, hw_id: int) -> None:
    values = await coordinator.async_dp_exchange(dp, codes.build_pin_delete(member_id, hw_id))
    results = [codes.parse_pin_delete(v) for v in values if len(v) >= 7]
    if not results:
        raise HomeAssistantError("No response from lock for PIN deletion")
    if results[-1] == 0x00:
        raise HomeAssistantError("Lock reported PIN deletion failed")
    if results[-1] == 0x01:
        _LOGGER.info("PIN hw_id=%d did not exist on the lock", hw_id)


async def _async_std_create_temp(hass, call, mac, coordinator, dp) -> dict:
    eff_ts = _to_ts(call.data["effective_time"])
    exp_ts = _to_ts(call.data["expiry_time"])
    times = call.data.get("times", 0)
    try:
        validity = codes.build_validity(
            eff_ts, exp_ts,
            weekdays=call.data.get("weekdays"),
            day_start=_to_hm(call.data.get("daily_start"), (0, 0)),
            day_end=_to_hm(call.data.get("daily_end"), (23, 59)),
        )
        payload = codes.build_temp_create(call.data["pin_code"], validity, times)
    except codes.CodeError as exc:
        raise HomeAssistantError(str(exc)) from exc
    values = await coordinator.async_dp_exchange(dp, payload)
    replies = [codes.parse_hw_result(v) for v in values if len(v) >= 2]
    if not replies:
        raise HomeAssistantError("No response from lock for temporary password creation")
    hw_id, result = replies[-1]
    if result != 0x00:
        raise HomeAssistantError(
            f"Lock refused temporary password: {codes.TEMP_CREATE_RESULTS.get(result, hex(result))}"
        )
    store: CredentialStore = hass.data[DOMAIN]["credential_store"]
    rec = await store.async_add_temp_password(
        lock_entry_id=mac, name=call.data["name"], effective=eff_ts, expiry=exp_ts,
        hw_id=hw_id, times=times,
    )
    return {"password_id": rec.password_id, "hw_id": hw_id}
