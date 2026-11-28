"""Unit tests for the DP71 ble_unlock_check helpers (no Home Assistant needed)."""

import base64
import importlib.util
import struct
from pathlib import Path

import pytest

_PATH = Path(__file__).parents[1] / "custom_components" / "tuya_ble_lock" / "nedis_unlock.py"
_spec = importlib.util.spec_from_file_location("nedis_unlock", _PATH)
nu = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nu)

# Lock report: peripheral 0001 | central ffff | random "87654321" | action 01
# | ts | method 00 | result 00
REPORT = bytes.fromhex("0001ffff") + b"87654321" + b"\x01" + struct.pack(">I", 1700000000) + b"\x00\x00"


def test_decode_base64_and_hex():
    assert nu.decode_check(base64.b64encode(REPORT).decode()) == REPORT
    assert nu.decode_check(REPORT.hex()) == REPORT
    assert nu.decode_check(REPORT) == REPORT


@pytest.mark.parametrize("value", [None, "", "!!!", base64.b64encode(b"short").decode()])
def test_decode_invalid(value):
    with pytest.raises(nu.Dp71Error):
        nu.decode_check(value)


def test_build_request_layout():
    req = nu.build_request(REPORT, nu.ACTION_UNLOCK, ts=0x11223344)
    assert len(req) == 19
    assert req[0:2] == b"\xff\xff"  # central (phone)
    assert req[2:4] == b"\x00\x01"  # peripheral
    assert req[4:12] == b"87654321"
    assert req[12] == 0x01
    assert req[13:17] == bytes.fromhex("11223344")
    assert req[17:19] == b"\x00\x01"


def test_parse_reply():
    req = nu.build_request(REPORT, ts=1)
    ok = req[2:4] + req[0:2] + req[4:18] + b"\x00"
    assert nu.parse_reply(ok, req) == 0
    refused = ok[:18] + b"\x04"
    assert nu.parse_reply(refused, req) == 4
    assert nu.result_message(4) == "random number error"
    with pytest.raises(nu.Dp71Error):
        nu.parse_reply(req[:18] + b"\x00", req[:4] + b"00000000" + req[12:])
