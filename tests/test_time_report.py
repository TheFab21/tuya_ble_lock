"""Timestamped DP reports (0x8003) captured on a Nedis key box."""

import importlib.util
import sys
import types
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

_PKG = Path(__file__).parents[1] / "custom_components" / "tuya_ble_lock"
pkg = types.ModuleType("tbl")
pkg.__path__ = [str(_PKG)]
sys.modules["tbl"] = pkg
for name in ("ble_crypto", "ble_protocol"):
    spec = importlib.util.spec_from_file_location(f"tbl.{name}", _PKG / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[f"tbl.{name}"] = mod
    spec.loader.exec_module(mod)
bp = sys.modules["tbl.ble_protocol"]


def test_bluetooth_unlock_event():
    ts, dps = bp.parse_dp_report_time(bytes.fromhex("016b0b4a4713020400000001"))
    assert ts == 0x6B0B4A47  # 2026-11-28 21:40:23 UTC
    assert dps == [{"id": 19, "type": 2, "len": 4, "raw": b"\x00\x00\x00\x01"}]


def test_ms_timestamp_and_garbage():
    ts, dps = bp.parse_dp_report_time(b"\x00" + b"1795902023000" + bytes.fromhex("0d020400000002"))
    assert ts == 1795902023 and dps[0]["id"] == 13 and dps[0]["raw"] == b"\x00\x00\x00\x02"
    assert bp.parse_dp_report_time(b"") == (None, [])
    assert bp.parse_dp_report_time(b"\x05\x01") == (None, [])
