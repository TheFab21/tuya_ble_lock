"""DP71 ``ble_unlock_check`` helpers (Bluetooth unlock with verification).

Tuya "Unlock and lock" datapoint (DP 71, raw), see the Tuya BLE lock
Data Point Reference:

Request (app -> lock), 19 bytes::

    central_id(2) | peripheral_id(2) | random(8) | action(1)
    | timestamp(4, BE) | method(1) | information(1)

Report (lock -> app/cloud), 19 bytes::

    peripheral_id(2) | central_id(2) | random(8) | action(1)
    | timestamp(4, BE) | method(1) | return_value(1)

The ``random`` number is device specific (set when the lock is bound to the
Tuya app). It cannot be derived locally: it is taken from the last DP71
report, which the Tuya cloud keeps as the ``ble_unlock_check`` status
(``dps["71"]``, base64) and which the lock sends again after every
Bluetooth unlock. The IDs are reversed between report and request.
"""

from __future__ import annotations

import base64
import binascii
import struct
import time

DP_BLE_UNLOCK_CHECK = 71
DP71_LEN = 19

ACTION_LOCK = 0x00
ACTION_UNLOCK = 0x01
METHOD_APP = 0x00

RESULT_MESSAGES = {
    0x00: "success",
    0x01: "failure",
    0x02: "central ID error",
    0x03: "peripheral ID error",
    0x04: "random number error",
    0x05: "parameter error",
    0x06: "unlocking declined (double lock active)",
}


class Dp71Error(Exception):
    """Invalid DP71 template or negative DP71 reply."""


def decode_check(value: str | bytes | None) -> bytes:
    """Decode a ``ble_unlock_check`` value (base64 or hex) to raw bytes."""
    if not value:
        raise Dp71Error("no ble_unlock_check value available")
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        text = value.strip()
        raw = b""
        if len(text) == DP71_LEN * 2:
            try:
                raw = bytes.fromhex(text)
            except ValueError:
                raw = b""
        if not raw:
            try:
                raw = base64.b64decode(text, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise Dp71Error("ble_unlock_check is neither base64 nor hex") from exc
    if len(raw) < DP71_LEN:
        raise Dp71Error(f"ble_unlock_check too short ({len(raw)} bytes)")
    return raw[:DP71_LEN]


def encode_check(raw: bytes) -> str:
    """Encode a DP71 report as base64 (same format as the Tuya cloud)."""
    return base64.b64encode(raw).decode("ascii")


def build_request(check: bytes, action: int = ACTION_UNLOCK, ts: int | None = None) -> bytes:
    """Build the 19-byte DP71 request from a DP71 report template."""
    if len(check) < DP71_LEN:
        raise Dp71Error("DP71 template too short")
    peripheral_id = check[0:2]
    central_id = check[2:4]
    random = check[4:12]
    if ts is None:
        ts = int(time.time())
    return (
        central_id
        + peripheral_id
        + random
        + bytes([action & 0xFF])
        + struct.pack(">I", ts & 0xFFFFFFFF)
        + bytes([METHOD_APP, 0x01])
    )


def parse_reply(raw: bytes, request: bytes) -> int:
    """Return the lock's DP71 return value; raise if the reply does not match."""
    if len(raw) < DP71_LEN:
        raise Dp71Error(f"DP71 reply too short ({len(raw)} bytes)")
    # Reply IDs are the request IDs reversed, random number must match.
    if raw[0:2] != request[2:4] or raw[2:4] != request[0:2] or raw[4:12] != request[4:12]:
        raise Dp71Error("DP71 reply does not match the request")
    return raw[18]


def result_message(code: int) -> str:
    return RESULT_MESSAGES.get(code, f"unknown code 0x{code:02x}")
