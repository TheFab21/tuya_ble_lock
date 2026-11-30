"""PIN codes and temporary codes for Tuya BLE locks (Tuya standard DPs).

Formats from the Tuya Bluetooth lock Data Point Reference:

* DP 1  ``unlock_method_create`` - add a PIN for a member
* DP 2  ``unlock_method_delete`` - delete a member's PIN
* DP 51 ``temporary_password_creat`` - add a temporary code (no member)
* DP 52 ``temporary_password_delete`` - delete a temporary code
* DP 54 ``synch_method`` - full sync of the unlock methods stored in the lock

Passwords are sent one byte per digit (``1234`` -> ``01 02 03 04``).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

DP_CREATE = 1
DP_DELETE = 2
DP_TEMP_CREATE = 51
DP_TEMP_DELETE = 52
DP_SYNC = 54

TYPE_PASSWORD = 0x01
TYPE_TEMP_PASSWORD = 0xF0

STAGE_START = 0x00
STAGE_FAILED = 0xFD
STAGE_CANCEL = 0xFE
STAGE_DONE = 0xFF

PERMANENT_START = 0x386CD300  # 2000-01-01 00:00:00 UTC
PERMANENT_END = 0x72BC9B7F  # 2030-12-31 23:59:59 UTC

PIN_MIN_LEN = 6
PIN_MAX_LEN = 10

# Weekday names -> bit in the weekly recurrence byte (bit 0 = Sunday).
WEEKDAY_BITS = {
    "sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}

TEMP_CREATE_RESULTS = {
    0x00: "success",
    0x01: "failure",
    0x02: "no available hardware ID",
    0x03: "repeated password",
}
TEMP_DELETE_RESULTS = {
    0x00: "success",
    0x01: "failure",
    0x02: "temporary password does not exist",
}


class CodeError(Exception):
    """Invalid code parameters or negative reply from the lock."""


def pin_digits(pin: str) -> bytes:
    """Validate a PIN and encode it one byte per digit."""
    if not pin.isdigit() or not PIN_MIN_LEN <= len(pin) <= PIN_MAX_LEN:
        raise CodeError(f"PIN must be {PIN_MIN_LEN} to {PIN_MAX_LEN} digits")
    return bytes(int(d) for d in pin)


def build_validity(
    start_ts: int = PERMANENT_START,
    end_ts: int = PERMANENT_END,
    weekdays: list[str] | None = None,
    day_start: tuple[int, int] = (0, 0),
    day_end: tuple[int, int] = (23, 59),
) -> bytes:
    """17-byte validity block (Appendix 1). Weekly schedule if weekdays given."""
    if end_ts <= start_ts:
        raise CodeError("end time must be after start time")
    if weekdays:
        bits = 0
        for day in weekdays:
            key = day.lower()[:3]
            if key not in WEEKDAY_BITS:
                raise CodeError(f"unknown weekday: {day}")
            bits |= 1 << WEEKDAY_BITS[key]
        recurrence = bytes([0x02, 0x00, 0x00, 0x00, bits])
        hours = bytes([day_start[0], day_start[1], day_end[0], day_end[1]])
    else:
        recurrence = b"\x00" * 5
        hours = b"\x00" * 4
    return struct.pack(">II", start_ts, end_ts) + recurrence + hours


def build_pin_create(member_id: int, pin: str, admin: bool = False,
                     validity: bytes | None = None, times: int = 0) -> bytes:
    """DP 1 payload: add a PIN for a member (hardware ID chosen by the lock)."""
    if not 0x01 <= member_id <= 0x64:
        raise CodeError("member ID must be 1 to 100")
    digits = pin_digits(pin)
    return (
        bytes([TYPE_PASSWORD, STAGE_START, 0x01 if admin else 0x00, member_id, 0xFF])
        + (validity or build_validity())
        + bytes([times & 0xFF, len(digits)])
        + digits
    )


@dataclass
class CreateReply:
    stage: int
    member_id: int
    hw_id: int
    result: int

    @property
    def done(self) -> bool:
        return self.stage in (STAGE_DONE, STAGE_FAILED, STAGE_CANCEL)

    @property
    def ok(self) -> bool:
        return self.stage == STAGE_DONE and self.result == 0x00


def parse_pin_create(raw: bytes) -> CreateReply:
    """DP 1 reply: type, stage, admin, member, hw_id, times, result[, uid(2)]."""
    if len(raw) < 7:
        raise CodeError(f"DP1 reply too short ({len(raw)} bytes)")
    return CreateReply(stage=raw[1], member_id=raw[3], hw_id=raw[4], result=raw[6])


def build_pin_delete(member_id: int, hw_id: int, admin: bool = False) -> bytes:
    """DP 2 payload: delete one PIN (type 0x01 = a specified unlock method)."""
    return bytes([0x01, 0x00, 0x01 if admin else 0x00, member_id & 0xFF,
                  hw_id & 0xFF, TYPE_PASSWORD])


def parse_pin_delete(raw: bytes) -> int:
    """DP 2 reply return value: 0xFF deleted, 0x01 does not exist, 0x00 failed."""
    if len(raw) < 7:
        raise CodeError(f"DP2 reply too short ({len(raw)} bytes)")
    return raw[6]


def build_temp_create(pin: str, validity: bytes, times: int = 0) -> bytes:
    """DP 51 payload: type 0, validity, number of times (0 = unlimited), PIN."""
    digits = pin_digits(pin)
    return b"\x00" + validity + bytes([times & 0xFF, len(digits)]) + digits


def parse_hw_result(raw: bytes) -> tuple[int, int]:
    """DP 51 / DP 52 reply: (hardware ID, return value)."""
    if len(raw) < 2:
        raise CodeError(f"reply too short ({len(raw)} bytes)")
    return raw[0], raw[1]


def build_temp_delete(hw_id: int) -> bytes:
    """DP 52 payload: hardware ID of the temporary code."""
    return bytes([hw_id & 0xFF])


def build_sync_request(types: tuple[int, ...] = (TYPE_PASSWORD,)) -> bytes:
    """DP 54 payload: list of unlock method types the lock should report."""
    return bytes(types)


@dataclass
class SyncResult:
    finished: bool = False
    total_packets: int | None = None
    packets: list[bytes] = field(default_factory=list)


def parse_sync(values: list[bytes]) -> SyncResult:
    """Collect DP 54 reports: ``00 <seq> <data>`` packets then ``01 <total>``."""
    result = SyncResult()
    for raw in values:
        if not raw:
            continue
        if raw[0] == 0x00 and len(raw) >= 2:
            result.packets.append(raw[2:])
        elif raw[0] == 0x01:
            result.finished = True
            result.total_packets = raw[1] if len(raw) > 1 else None
    return result


SYNC_ENTRY_LEN = 5

TYPE_NAMES = {
    0x01: "pin", 0x02: "card", 0x03: "fingerprint", 0x04: "face",
    0x05: "palm", 0x06: "finger_vein", 0x09: "iris", 0x0A: "phone_key",
}


def _split_entries(data: bytes) -> list[bytes]:
    """Split sync data into 5-byte entries.

    Observed on the Nedis BTHKB11BK: entries are prefixed by their index
    (``00 <5 bytes> 01 <5 bytes> ...``). Fall back to plain 5-byte entries.
    """
    step = SYNC_ENTRY_LEN + 1
    if data and len(data) % step == 0 and all(
        data[i * step] == i for i in range(len(data) // step)
    ):
        return [data[i * step + 1:(i + 1) * step] for i in range(len(data) // step)]
    return [
        data[i:i + SYNC_ENTRY_LEN]
        for i in range(0, len(data) - SYNC_ENTRY_LEN + 1, SYNC_ENTRY_LEN)
    ]


def decode_sync_entries(packets: list[bytes]) -> list[dict]:
    """Decode DP 54 sync data into unlock methods.

    Each entry is ``type | hw_id | member_id | ? | ?`` (e.g. ``01 02 01 02 01``
    for a PIN in slot 2 of member 1). The last two bytes are not documented
    by Tuya and are returned in ``raw``.
    """
    entries: list[dict] = []
    for data in packets:
        for e in _split_entries(data):
            entries.append({
                "type": TYPE_NAMES.get(e[0], f"0x{e[0]:02x}"),
                "hw_id": e[1],
                "member_id": e[2],
                "raw": e.hex(),
            })
    return entries


def sync_is_final(raw: bytes) -> bool:
    return bool(raw) and raw[0] == 0x01
