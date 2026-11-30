"""Tamper-evident, append-only audit ledger.

Each record is one JSON line::

    {"seq": 0, "timestamp": "...", "run_id": "...", "event_type": "...",
     "payload": {...}, "prev_hash": "<64 hex>", "hash": "<64 hex>"}

``hash`` is SHA-256 over the canonical JSON of every other field, and ``prev_hash`` is the
``hash`` of the previous record (``GENESIS_HASH`` for the first). Editing, reordering,
inserting or deleting any record that is followed by another record breaks the chain and
is reported by :meth:`AuditLedger.verify_chain`.

Limitation (inherent to any hash chain without an external anchor): removing the *last*
N records leaves a valid shorter chain. Record :meth:`AuditLedger.head_hash` somewhere
outside the ledger (the CLI prints it after every run) and pass it back as
``expected_head`` / ``expected_entries`` to detect tail truncation.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable

if os.name == "nt":
    import msvcrt
else:
    import fcntl

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64
_REQUIRED_KEYS = ("seq", "timestamp", "run_id", "event_type", "payload", "prev_hash", "hash")


class LedgerError(Exception):
    """Raised when the ledger cannot be safely appended to."""


def canonical_json(obj: Any) -> str:
    """Deterministic JSON encoding used for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def compute_entry_hash(
    seq: int, timestamp: str, run_id: str, event_type: str, payload: Any, prev_hash: str
) -> str:
    body = canonical_json(
        {
            "seq": seq,
            "timestamp": timestamp,
            "run_id": run_id,
            "event_type": event_type,
            "payload": payload,
            "prev_hash": prev_hash,
        }
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


@dataclass
class VerificationResult:
    valid: bool
    entries: int
    head_hash: str = GENESIS_HASH
    error: str | None = None
    broken_line: int | None = None  # 1-based line number of the first bad record

    def __bool__(self) -> bool:
        return self.valid

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON key")
    return fields


@contextmanager
def _open_locked(path: Path, mode: str) -> Iterator[BinaryIO]:
    """Serialize writers and give readers a consistent snapshot of this ledger."""
    with path.open(mode) as fh:
        if os.name == "nt":
            # Windows can lock a range beyond EOF, including byte zero of a new ledger.
            os.lseek(fh.fileno(), 0, os.SEEK_SET)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        else:
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH if mode == "rb" else fcntl.LOCK_EX)
        try:
            yield fh
        finally:
            if os.name == "nt":
                os.lseek(fh.fileno(), 0, os.SEEK_SET)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class AuditLedger:
    """Append-only JSON Lines ledger with a SHA-256 hash chain."""

    def __init__(self, path: str | os.PathLike[str], clock: Callable[[], datetime] = _utc_now) -> None:
        self.path = Path(path)
        self._clock = clock
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ writing
    def append(self, run_id: str, event_type: str, payload: Any = None) -> dict[str, Any]:
        """Append one record and return it. Raises :class:`LedgerError` on a corrupt tail."""
        if not run_id or not event_type:
            raise ValueError("run_id and event_type are required")
        try:
            normalized = json.loads(json.dumps({} if payload is None else payload, default=str, allow_nan=False))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"payload is not JSON serializable: {exc}") from exc

        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with _open_locked(self.path, "a+b") as fh:
                last = self._read_last_entry(fh)
                seq = 0 if last is None else last["seq"] + 1
                prev_hash = GENESIS_HASH if last is None else last["hash"]
                timestamp = self._clock().astimezone(timezone.utc).isoformat(timespec="microseconds")
                entry = {
                    "seq": seq,
                    "timestamp": timestamp,
                    "run_id": run_id,
                    "event_type": event_type,
                    "payload": normalized,
                    "prev_hash": prev_hash,
                    "hash": compute_entry_hash(seq, timestamp, run_id, event_type, normalized, prev_hash),
                }
                # A valid final JSON record may have been saved without its newline.
                if last is not None:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        fh.write(b"\n")
                fh.write((json.dumps(entry, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii"))
                fh.flush()
                os.fsync(fh.fileno())
        return entry

    @staticmethod
    def _read_last_entry(fh: Any) -> dict[str, Any] | None:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell()
        if pos == 0:
            return None
        data = b""
        while pos > 0:
            step = min(4096, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            if b"\n" in data[:-1]:
                break
        last_line = data.removesuffix(b"\n").rsplit(b"\n", 1)[-1]
        try:
            entry = json.loads(last_line.decode("utf-8"), object_pairs_hook=_unique_fields)
            if not isinstance(entry, dict) or set(entry) != set(_REQUIRED_KEYS):
                raise ValueError("unexpected fields")
            if type(entry["seq"]) is not int or entry["seq"] < 0:
                raise ValueError("invalid sequence")
            if entry["hash"] != compute_entry_hash(
                entry["seq"], entry["timestamp"], entry["run_id"], entry["event_type"],
                entry["payload"], entry["prev_hash"],
            ):
                raise ValueError("hash mismatch")
        except (ValueError, TypeError) as exc:
            raise LedgerError(
                "ledger tail is corrupt or tampered with; refusing to append (run --verify-ledger)"
            ) from exc
        return entry

    # ---------------------------------------------------------------- verifying
    def verify_chain(
        self, expected_head: str | None = None, expected_entries: int | None = None
    ) -> VerificationResult:
        """Recompute the whole chain. Optional anchors detect tail truncation."""
        if not self.path.exists():
            return VerificationResult(False, 0, error="ledger file not found")

        prev_hash = GENESIS_HASH
        count = 0
        with _open_locked(self.path, "rb") as fh:
            for line_no, raw in enumerate(fh, start=1):
                if not raw.strip():
                    return VerificationResult(False, count, prev_hash, f"blank line at line {line_no}", line_no)
                try:
                    entry = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
                except ValueError:
                    return VerificationResult(False, count, prev_hash, f"malformed JSON at line {line_no}", line_no)
                if not isinstance(entry, dict) or set(entry) != set(_REQUIRED_KEYS):
                    return VerificationResult(False, count, prev_hash, f"unexpected record shape at line {line_no}", line_no)
                if type(entry["seq"]) is not int or entry["seq"] != count:
                    return VerificationResult(
                        False, count, prev_hash,
                        f"sequence break at line {line_no}: expected seq {count}, found {entry['seq']} (record deleted, inserted or reordered)",
                        line_no,
                    )
                if entry["prev_hash"] != prev_hash:
                    return VerificationResult(
                        False, count, prev_hash,
                        f"prev_hash mismatch at line {line_no} (earlier record altered or removed)", line_no,
                    )
                try:
                    recomputed = compute_entry_hash(
                        entry["seq"], entry["timestamp"], entry["run_id"], entry["event_type"],
                        entry["payload"], entry["prev_hash"],
                    )
                except (TypeError, ValueError):
                    return VerificationResult(False, count, prev_hash, f"unhashable record at line {line_no}", line_no)
                if recomputed != entry["hash"]:
                    return VerificationResult(
                        False, count, prev_hash, f"hash mismatch at line {line_no} (record contents altered)", line_no
                    )
                prev_hash = entry["hash"]
                count += 1

        if expected_entries is not None and count != expected_entries:
            return VerificationResult(
                False, count, prev_hash, f"expected {expected_entries} entries but found {count} (truncation or extra records)"
            )
        if expected_head is not None and prev_hash != expected_head:
            return VerificationResult(False, count, prev_hash, "head hash does not match the expected anchor")
        return VerificationResult(True, count, prev_hash)

    def head_hash(self) -> str:
        """Hash of the most recent record (``GENESIS_HASH`` if the ledger is empty/missing)."""
        if not self.path.exists():
            return GENESIS_HASH
        with _open_locked(self.path, "rb") as fh:
            last = self._read_last_entry(fh)
        return GENESIS_HASH if last is None else str(last["hash"])

    def read_entries(self) -> list[dict[str, Any]]:
        """Parse all records (no verification). Useful for reporting and tests."""
        if not self.path.exists():
            return []
        with _open_locked(self.path, "rb") as fh:
            return [json.loads(line.decode("utf-8")) for line in fh if line.strip()]
