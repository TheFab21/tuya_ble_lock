"""Unit tests for the Tuya standard PIN / temporary code payloads."""

import importlib.util
import struct
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).parents[1] / "custom_components" / "tuya_ble_lock" / "nedis_codes.py"
_spec = importlib.util.spec_from_file_location("nedis_codes", _PATH)
c = importlib.util.module_from_spec(_spec)
sys.modules["nedis_codes"] = c  # needed by dataclasses
_spec.loader.exec_module(c)


def test_validity_permanent_and_tuya_example():
    v = c.build_validity()
    assert len(v) == 17
    assert v[:8] == struct.pack(">II", 0x386CD300, 0x72BC9B7F)
    assert v[8:] == b"\x00" * 9
    # Example from the Tuya Data Point Reference: Mon-Fri 08:00-08:30.
    ex = c.build_validity(0x5A6A6F80, 0x5B6A4DD0, ["mon", "tue", "wed", "thu", "fri"], (8, 0), (8, 30))
    assert ex.hex() == "5a6a6f805b6a4dd0020000003e0800081e"


def test_validity_errors():
    with pytest.raises(c.CodeError):
        c.build_validity(10, 5)
    with pytest.raises(c.CodeError):
        c.build_validity(1, 2, ["xyz"])


@pytest.mark.parametrize("pin", ["12345", "12345678901", "12a456", ""])
def test_pin_validation(pin):
    with pytest.raises(c.CodeError):
        c.pin_digits(pin)


def test_pin_create_layout():
    p = c.build_pin_create(3, "123456", admin=False)
    assert p[:5] == bytes([0x01, 0x00, 0x00, 0x03, 0xFF])
    assert p[5:22] == c.build_validity()
    assert p[22:24] == bytes([0x00, 6])
    assert p[24:] == bytes([1, 2, 3, 4, 5, 6])
    with pytest.raises(c.CodeError):
        c.build_pin_create(0, "123456")


def test_pin_create_reply():
    r = c.parse_pin_create(bytes([0x01, 0xFF, 0x00, 0x03, 0x07, 0x00, 0x00, 0x00, 0x00]))
    assert r.done and r.ok and r.hw_id == 7 and r.member_id == 3
    r = c.parse_pin_create(bytes([0x01, 0x00, 0x00, 0x03, 0xFF, 0x01, 0x00]))
    assert not r.done


def test_pin_delete():
    assert c.build_pin_delete(3, 7) == bytes([0x01, 0x00, 0x00, 0x03, 0x07, 0x01])
    assert c.parse_pin_delete(bytes([1, 0, 0, 3, 7, 1, 0xFF])) == 0xFF


def test_temp_create_and_delete():
    v = c.build_validity(1700000000, 1700086400)
    p = c.build_temp_create("654321", v, times=1)
    assert p[0] == 0x00 and p[1:18] == v and p[18:20] == bytes([1, 6])
    assert p[20:] == bytes([6, 5, 4, 3, 2, 1])
    assert c.parse_hw_result(b"\x05\x00") == (5, 0)
    assert c.build_temp_delete(5) == b"\x05"


def test_sync():
    values = [b"\x00\x00\xaa\xbb", b"\x00\x01\xcc", b"\x01\x02"]
    assert not c.sync_is_final(values[0]) and c.sync_is_final(values[2])
    r = c.parse_sync(values)
    assert r.finished and r.total_packets == 2 and r.packets == [b"\xaa\xbb", b"\xcc"]
    assert c.build_sync_request((0x01, 0xF0)) == b"\x01\xf0"


def test_decode_sync_nedis_capture():
    # Real answer of a Nedis BTHKB11BK to request "01" (two PINs, slots 1 and 2).
    sync = c.parse_sync([bytes.fromhex("0000000101010101010102010201"), bytes.fromhex("0101")])
    assert sync.finished and sync.total_packets == 1
    entries = c.decode_sync_entries(sync.packets)
    assert [(e["type"], e["hw_id"], e["member_id"]) for e in entries] == [
        ("pin", 1, 1), ("pin", 2, 1),
    ]
