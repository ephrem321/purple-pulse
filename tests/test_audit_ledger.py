from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest

from src.audit_ledger import GENESIS_HASH, AuditLedger, LedgerError, compute_entry_hash


def _fill(ledger, n=5):
    for i in range(n):
        ledger.append("run-1", f"event_{i}", {"i": i, "note": "x"})


def _lines(path):
    return path.read_text().splitlines()


def _write(path, lines):
    path.write_text("\n".join(lines) + "\n")


def test_empty_and_missing(tmp_path):
    ledger = AuditLedger(tmp_path / "l.jsonl")
    res = ledger.verify_chain()
    assert not res.valid and "not found" in res.error
    assert ledger.head_hash() == GENESIS_HASH
    (tmp_path / "l.jsonl").write_text("")
    assert ledger.verify_chain().valid and ledger.verify_chain().entries == 0


def test_entry_schema_and_chain_links(ledger):
    first = ledger.append("run-1", "run_started", {"a": 1})
    second = ledger.append("run-1", "run_completed", {"b": 2})
    assert set(first) == {"seq", "timestamp", "run_id", "event_type", "payload", "prev_hash", "hash"}
    assert first["prev_hash"] == GENESIS_HASH
    assert second["prev_hash"] == first["hash"]
    assert (first["seq"], second["seq"]) == (0, 1)
    assert len(first["hash"]) == 64 and int(first["hash"], 16) >= 0
    assert first["hash"] == compute_entry_hash(0, first["timestamp"], "run-1", "run_started", {"a": 1}, GENESIS_HASH)
    assert first["timestamp"].endswith("+00:00")


def test_valid_chain_verifies(ledger):
    _fill(ledger, 10)
    res = ledger.verify_chain()
    assert res.valid and res.entries == 10 and res.head_hash == ledger.head_hash()


def test_chain_continues_across_instances(tmp_path):
    path = tmp_path / "l.jsonl"
    AuditLedger(path).append("r", "a", {})
    AuditLedger(path).append("r", "b", {})
    entries = AuditLedger(path).read_entries()
    assert [e["seq"] for e in entries] == [0, 1] and entries[1]["prev_hash"] == entries[0]["hash"]
    assert AuditLedger(path).verify_chain().valid


def test_clock_is_injectable_and_utc(tmp_path):
    fixed = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
    e = AuditLedger(tmp_path / "l.jsonl", clock=lambda: fixed).append("r", "t", {})
    assert e["timestamp"].startswith("2026-03-01T12:00:00")


def test_modified_payload_detected(ledger):
    _fill(ledger)
    lines = _lines(ledger.path)
    rec = json.loads(lines[2])
    rec["payload"]["i"] = 999
    lines[2] = json.dumps(rec)
    _write(ledger.path, lines)
    res = ledger.verify_chain()
    assert not res.valid and res.broken_line == 3 and "altered" in res.error


@pytest.mark.parametrize("field,value", [("run_id", "evil"), ("event_type", "forged"), ("timestamp", "2020-01-01T00:00:00+00:00")])
def test_modified_metadata_detected(ledger, field, value):
    _fill(ledger)
    lines = _lines(ledger.path)
    rec = json.loads(lines[1])
    rec[field] = value
    lines[1] = json.dumps(rec)
    _write(ledger.path, lines)
    assert not ledger.verify_chain().valid


def test_rehashed_tampered_record_still_breaks_chain(ledger):
    """An attacker who recomputes one record's hash still breaks the next record's prev_hash."""
    _fill(ledger)
    lines = _lines(ledger.path)
    rec = json.loads(lines[1])
    rec["payload"] = {"forged": True}
    rec["hash"] = compute_entry_hash(rec["seq"], rec["timestamp"], rec["run_id"], rec["event_type"], rec["payload"], rec["prev_hash"])
    lines[1] = json.dumps(rec)
    _write(ledger.path, lines)
    res = ledger.verify_chain()
    assert not res.valid and res.broken_line == 3


def test_deleted_middle_record_detected(ledger):
    _fill(ledger)
    lines = _lines(ledger.path)
    del lines[2]
    _write(ledger.path, lines)
    res = ledger.verify_chain()
    assert not res.valid and res.broken_line == 3 and "sequence" in res.error


def test_deleted_first_record_detected(ledger):
    _fill(ledger)
    _write(ledger.path, _lines(ledger.path)[1:])
    assert not ledger.verify_chain().valid


def test_reordered_records_detected(ledger):
    _fill(ledger)
    lines = _lines(ledger.path)
    lines[1], lines[2] = lines[2], lines[1]
    _write(ledger.path, lines)
    assert not ledger.verify_chain().valid


def test_forged_inserted_record_detected(ledger):
    _fill(ledger)
    lines = _lines(ledger.path)
    forged = json.loads(lines[1])
    forged["payload"] = {"forged": True}
    lines.insert(2, json.dumps(forged))
    _write(ledger.path, lines)
    assert not ledger.verify_chain().valid


@pytest.mark.parametrize("mutate", [
    lambda lines: lines.insert(1, ""),                   # blank line
    lambda lines: lines.__setitem__(1, "{broken json"),  # malformed
    lambda lines: lines.__setitem__(1, "[]"),            # wrong shape
    lambda lines: lines.__setitem__(1, json.dumps({**json.loads(lines[1]), "extra": 1})),
])
def test_structural_corruption_detected(ledger, mutate):
    _fill(ledger)
    lines = _lines(ledger.path)
    mutate(lines)
    _write(ledger.path, lines)
    assert not ledger.verify_chain().valid


def test_tail_truncation_needs_an_external_anchor(ledger):
    _fill(ledger, 6)
    anchor_head, anchor_count = ledger.head_hash(), 6
    _write(ledger.path, _lines(ledger.path)[:4])
    assert ledger.verify_chain().valid                       # inherent hash-chain limitation
    assert not ledger.verify_chain(expected_entries=anchor_count).valid
    assert not ledger.verify_chain(expected_head=anchor_head).valid


def test_anchor_matches_when_untouched(ledger):
    _fill(ledger, 3)
    assert ledger.verify_chain(expected_head=ledger.head_hash(), expected_entries=3).valid


def test_append_refuses_corrupt_tail(ledger):
    _fill(ledger, 2)
    with open(ledger.path, "a") as fh:
        fh.write("garbage-not-json\n")
    with pytest.raises(LedgerError):
        ledger.append("run-1", "late", {})
    assert not ledger.verify_chain().valid


def test_append_preserves_valid_unterminated_final_line(ledger):
    _fill(ledger, 2)
    ledger.path.write_bytes(ledger.path.read_bytes().rstrip(b"\n"))
    assert ledger.verify_chain().valid
    ledger.append("run-1", "next", {})
    assert ledger.verify_chain(expected_entries=3).valid


@pytest.mark.parametrize("damage", ["payload", "blank line", "duplicate field", "invalid bytes"])
def test_refuse_to_extend_damaged_final_line(ledger, damage):
    _fill(ledger, 2)
    data = ledger.path.read_bytes()
    if damage == "payload":
        data = data.replace(b'"i":1', b'"i":9')
    elif damage == "blank line":
        data += b"\n"
    elif damage == "duplicate field":
        data = data.replace(b'"i":1', b'"i":9,"i":1')
    else:
        data += b"\xff\n"
    ledger.path.write_bytes(data)
    assert not ledger.verify_chain().valid
    with pytest.raises(LedgerError):
        ledger.append("r", "late", {})
    assert ledger.path.read_bytes() == data


def test_payload_handling(ledger):
    e = ledger.append("r", "t", {"when": datetime(2026, 1, 1, tzinfo=timezone.utc), "nested": {"k": [1, 2]}})
    assert isinstance(e["payload"]["when"], str)
    assert ledger.verify_chain().valid
    with pytest.raises(ValueError):
        ledger.append("r", "t", {"bad": float("nan")})
    with pytest.raises(ValueError):
        ledger.append("", "t", {})
    assert ledger.append("r", "t", None)["payload"] == {}


def test_unicode_payload_round_trips(ledger):
    ledger.append("r", "t", {"name": "caf\u00e9 \u30c6\u30b9\u30c8"})
    assert ledger.verify_chain().valid


def test_concurrent_appends_keep_chain_valid(ledger):
    def worker(n):
        for i in range(25):
            ledger.append(f"run-{n}", "tick", {"i": i})

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    res = ledger.verify_chain()
    assert res.valid and res.entries == 200


def test_independent_writers_share_a_single_chain(tmp_path):
    path = tmp_path / "shared.jsonl"
    barrier = threading.Barrier(4)

    def writer(n):
        ledger = AuditLedger(path)
        barrier.wait()
        for i in range(5):
            ledger.append(str(n), "tick", {"i": i})

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(writer, range(4)))
    assert AuditLedger(path).verify_chain(expected_entries=20).valid
