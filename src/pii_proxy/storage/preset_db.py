"""Lazy per-(sandbox_id, generation) SQLite vault & hash-chained audit ledger (Path A)."""

from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pii_proxy._vendor.fieldkit_session import Budget, SessionAuthority

SANDBOX_ID_RE = re.compile(r"^[0-9a-f]{64}$")
GENESIS_HASH = "0" * 64

SCHEMA_STMTS: tuple[str, ...] = (
    "CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1),"
    " schema_version INTEGER NOT NULL CHECK (schema_version = 1),"
    " sandbox_id TEXT NOT NULL, generation INTEGER NOT NULL,"
    " created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL,"
    " closed_ms INTEGER, hmac_key BLOB NOT NULL CHECK (length(hmac_key) = 32)) STRICT",
    "CREATE TABLE preset_run (run_seq INTEGER PRIMARY KEY, preset_id TEXT NOT NULL,"
    " raw_sha256 TEXT NOT NULL, masked_sha256 TEXT NOT NULL, bundle_sha256 TEXT NOT NULL,"
    " restored_sha256 TEXT NOT NULL, status TEXT NOT NULL, created_ms INTEGER NOT NULL) STRICT",
    "CREATE TABLE vault_span (run_seq INTEGER NOT NULL, token TEXT NOT NULL,"
    " entity_class TEXT NOT NULL, byte_start INTEGER NOT NULL, byte_end INTEGER NOT NULL,"
    " surface_utf8 BLOB NOT NULL, span_hmac TEXT NOT NULL,"
    " PRIMARY KEY (run_seq, token, byte_start)) STRICT",
    "CREATE TABLE audit_entry (seq INTEGER PRIMARY KEY, ts_ms INTEGER NOT NULL,"
    " run_seq INTEGER, event_kind TEXT NOT NULL, actor_role TEXT NOT NULL,"
    " counts_json TEXT NOT NULL, payload_sha256 TEXT NOT NULL,"
    " prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL) STRICT",
)


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def build_session_authority(
    state_dir: Path, *, origin: str, secure_cookie: bool = True
) -> SessionAuthority:
    auth = SessionAuthority(
        state_dir / "session" / "v1" / "registry.db",
        origin=origin,
        lifetime_s=1800,
        budget=Budget(per_address=24, per_prefix=64, aggregate=512, window_s=300),
        busy_timeout_ms=2000,
        secure_cookie=secure_cookie,
    )
    auth.open()
    return auth


def compute_audit_entry_hash(
    *,
    seq: int,
    ts_ms: int,
    run_seq: int | None,
    event_kind: str,
    actor_role: str,
    counts_json: str,
    payload_sha256: str,
    prev_hash: str,
) -> str:
    material = (
        f"{seq}|{ts_ms}|{run_seq or 0}|{event_kind}|{actor_role}|"
        f"{counts_json}|{payload_sha256}|{prev_hash}"
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def verify_audit_chain(entries: Sequence[dict[str, Any]]) -> tuple[bool, int | None]:
    expected_prev = GENESIS_HASH
    for idx, row in enumerate(entries, start=1):
        seq = int(row["seq"])
        if seq != idx or row["prev_hash"] != expected_prev:
            return False, seq
        recomputed = compute_audit_entry_hash(
            seq=seq,
            ts_ms=int(row["ts_ms"]),
            run_seq=int(row["run_seq"]) if row["run_seq"] is not None else None,
            event_kind=str(row["event_kind"]),
            actor_role=str(row["actor_role"]),
            counts_json=str(row["counts_json"]),
            payload_sha256=str(row["payload_sha256"]),
            prev_hash=str(row["prev_hash"]),
        )
        if recomputed != row["entry_hash"]:
            return False, seq
        expected_prev = recomputed
    return True, None


def _open_strict_wal(db_path: Path, *, create: bool) -> sqlite3.Connection:
    mode = "rwc" if create else "ro"
    conn = sqlite3.connect(
        f"file:{urllib.parse.quote(str(db_path))}?mode={mode}",
        uri=True,
        isolation_level=None,
        timeout=2.0,
    )
    conn.execute("PRAGMA busy_timeout = 2000")
    if create:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA foreign_keys = ON")
        got = (
            conn.execute("PRAGMA journal_mode").fetchone()[0],
            conn.execute("PRAGMA synchronous").fetchone()[0],
            conn.execute("PRAGMA foreign_keys").fetchone()[0],
        )
        if got != ("wal", 2, 1):
            conn.close()
            raise RuntimeError(f"Unexpected SQLite pragmas: {got}")
    return conn


class PresetStore:
    """Manages lazy per-(sandbox_id, generation) SQLite files under <v1_dir>/."""

    def __init__(self, v1_dir: Path) -> None:
        self.v1_dir = v1_dir
        self._lock = threading.RLock()
        self._gen_floor: dict[str, int] = {}

    @staticmethod
    def validate_sandbox_id(sandbox_id: str) -> str:
        if not SANDBOX_ID_RE.fullmatch(sandbox_id):
            raise ValueError("Invalid sandbox_id format")
        return sandbox_id

    def _find_active_db_locked(self, sandbox_id: str, ts_ms: int) -> tuple[int, Path] | None:
        if not self.v1_dir.is_dir():
            return None
        candidates: list[tuple[int, Path]] = []
        prefix = f"{sandbox_id}_"
        for p in self.v1_dir.glob(f"{prefix}*.db"):
            stem_gen = p.stem[len(prefix) :]
            if stem_gen.isdigit():
                candidates.append((int(stem_gen), p))
        for gen, p in sorted(candidates, reverse=True):
            if gen < self._gen_floor.get(sandbox_id, 1):
                continue
            conn = _open_strict_wal(p, create=False)
            try:
                row = conn.execute("SELECT expires_ms, closed_ms FROM meta WHERE id = 1").fetchone()
            finally:
                conn.close()
            if row is not None and row[1] is None and int(row[0]) > ts_ms:
                return gen, p
        return None

    def current_generation(self, sandbox_id: str, ts_ms: int) -> int:
        self.validate_sandbox_id(sandbox_id)
        with self._lock:
            active = self._find_active_db_locked(sandbox_id, ts_ms)
            if active is not None:
                return active[0]
            return self._gen_floor.get(sandbox_id, 1)

    def _ensure_open_db_locked(
        self, sandbox_id: str, expires_ms: int, ts_ms: int
    ) -> tuple[int, Path, sqlite3.Connection]:
        active = self._find_active_db_locked(sandbox_id, ts_ms)
        if active is not None:
            gen, db_path = active
            return gen, db_path, _open_strict_wal(db_path, create=True)

        self.v1_dir.mkdir(parents=True, exist_ok=True)
        max_gen = self._gen_floor.get(sandbox_id, 1) - 1
        for p in self.v1_dir.glob(f"{sandbox_id}_*.db"):
            suf = p.stem[len(sandbox_id) + 1 :]
            if suf.isdigit():
                max_gen = max(max_gen, int(suf))
        gen = max_gen + 1
        db_path = self.v1_dir / f"{sandbox_id}_{gen}.db"
        conn = _open_strict_wal(db_path, create=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            for stmt in SCHEMA_STMTS:
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO meta (id, schema_version, sandbox_id, generation, created_ms,"
                " expires_ms, closed_ms, hmac_key) VALUES (1, 1, ?, ?, ?, ?, NULL, ?)",
                (sandbox_id, gen, ts_ms, max(expires_ms, ts_ms + 1000), secrets.token_bytes(32)),
            )
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            conn.close()
            raise
        self._gen_floor[sandbox_id] = gen
        return gen, db_path, conn
