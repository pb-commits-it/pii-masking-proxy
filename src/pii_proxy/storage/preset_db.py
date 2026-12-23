"""Lazy per-(sandbox_id, generation) SQLite vault & hash-chained audit ledger (Path A)."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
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


class AuditChainIntegrityError(RuntimeError):
    """Raised when sandbox SQLite ledger, tail anchor, vault rows, or master key is invalid."""

    def __init__(self, error_code: str, *, broken_seq: int | None = None) -> None:
        super().__init__(error_code)
        self.error_code = error_code
        self.broken_seq = broken_seq


SCHEMA_STMTS: tuple[str, ...] = (
    "CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1),"
    " schema_version INTEGER NOT NULL CHECK (schema_version = 1),"
    " sandbox_id TEXT NOT NULL, generation INTEGER NOT NULL,"
    " created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL,"
    " closed_ms INTEGER, hmac_key BLOB NOT NULL CHECK (length(hmac_key) = 32),"
    " last_audit_seq INTEGER NOT NULL DEFAULT 0,"
    " last_audit_hash TEXT NOT NULL,"
    " tail_hmac TEXT NOT NULL) STRICT",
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
    " prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,"
    " entry_hmac TEXT NOT NULL) STRICT",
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


def compute_audit_entry_hmac(
    master_key: bytes, *, sandbox_id: str, generation: int, seq: int, entry_hash: str
) -> str:
    msg = f"{sandbox_id}|{generation}|row|{seq}|{entry_hash}".encode("ascii")
    return hmac.new(master_key, msg, hashlib.sha256).hexdigest()


def compute_audit_tail_hmac(
    master_key: bytes, *, sandbox_id: str, generation: int, last_seq: int, last_hash: str
) -> str:
    msg = f"{sandbox_id}|{generation}|tail|{last_seq}|{last_hash}".encode("ascii")
    return hmac.new(master_key, msg, hashlib.sha256).hexdigest()


def compute_vault_span_mac(
    span_key: bytes,
    *,
    run_seq: int,
    token: str,
    entity_class: str,
    byte_start: int,
    byte_end: int,
    surface_utf8: bytes,
) -> str:
    prefix = f"{run_seq}|{token}|{entity_class}|{byte_start}|{byte_end}|".encode()
    mac = hmac.new(span_key, prefix + surface_utf8, hashlib.sha256).hexdigest()[:16]
    return f"hmac_sha256:{mac}"


def compute_run_vault_digest(
    rows: Sequence[tuple[int, str, str, int, int, bytes, str]],
) -> str:
    h = hashlib.sha256()
    for run_seq, token, entity_class, byte_start, byte_end, surface_utf8, span_hmac in sorted(
        rows, key=lambda r: (r[0], r[3], r[1])
    ):
        surf_sha = hashlib.sha256(bytes(surface_utf8)).hexdigest()
        h.update(
            f"{run_seq}|{token}|{entity_class}|{byte_start}|{byte_end}|{surf_sha}|{span_hmac}\n".encode(
                "ascii"
            )
        )
    return h.hexdigest()


def compute_preset_run_digest(
    *,
    run_seq: int,
    preset_id: str,
    raw_sha256: str,
    masked_sha256: str,
    bundle_sha256: str,
    restored_sha256: str,
    status: str,
) -> str:
    material = (
        f"{run_seq}|{preset_id}|{raw_sha256}|{masked_sha256}|"
        f"{bundle_sha256}|{restored_sha256}|{status}"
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


def _unlink_db_bundle(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink(missing_ok=True)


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
        self.master_key_path = v1_dir / ".audit-master.key"
        self._lock = threading.RLock()
        self._gen_floor: dict[str, int] = {}
        self._master_key_cache: bytes | None = None

    @staticmethod
    def validate_sandbox_id(sandbox_id: str) -> str:
        if not SANDBOX_ID_RE.fullmatch(sandbox_id):
            raise ValueError("Invalid sandbox_id format")
        return sandbox_id

    def get_audit_master_key_locked(self) -> bytes:
        self.v1_dir.mkdir(parents=True, exist_ok=True)
        if self.master_key_path.is_symlink():
            logging.getLogger("pii_proxy.storage").error(
                "Refusing symlinked .audit-master.key in %s", self.v1_dir
            )
            raise AuditChainIntegrityError("audit_master_key_invalid")
        if self.master_key_path.exists():
            if not self.master_key_path.is_file():
                logging.getLogger("pii_proxy.storage").error(
                    "Refusing non-regular .audit-master.key in %s", self.v1_dir
                )
                raise AuditChainIntegrityError("audit_master_key_invalid")
            raw = self.master_key_path.read_bytes()
            if len(raw) != 32:
                logging.getLogger("pii_proxy.storage").error(
                    "Refusing malformed .audit-master.key (%d bytes != 32)", len(raw)
                )
                raise AuditChainIntegrityError("audit_master_key_invalid")
            self._master_key_cache = raw
            return raw
        if self._master_key_cache is not None:
            return self._master_key_cache
        key = secrets.token_bytes(32)
        tmp_key = self.v1_dir / f".audit-master-{secrets.token_hex(4)}.tmp"
        fd = os.open(tmp_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        os.replace(tmp_key, self.master_key_path)
        self._master_key_cache = key
        return key

    def sandbox_db_bytes(self, sandbox_id: str) -> int:
        if not SANDBOX_ID_RE.fullmatch(sandbox_id) or not self.v1_dir.is_dir():
            return 0
        total = 0
        for p in self.v1_dir.glob(f"{sandbox_id}_*"):
            if p.is_file():
                total += p.stat().st_size
        return total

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
            try:
                if p.stat().st_size == 0:
                    _unlink_db_bundle(p)
                    continue
            except OSError:
                continue
            try:
                conn = _open_strict_wal(p, create=False)
                try:
                    row = conn.execute(
                        "SELECT expires_ms, closed_ms FROM meta WHERE id = 1"
                    ).fetchone()
                finally:
                    conn.close()
            except sqlite3.OperationalError as exc:
                if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                    raise
                return gen, p
            except sqlite3.DatabaseError:
                return gen, p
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
            try:
                return gen, db_path, _open_strict_wal(db_path, create=True)
            except sqlite3.OperationalError as exc:
                if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                    raise
                raise AuditChainIntegrityError("sandbox_db_corrupt", broken_seq=1) from exc
            except sqlite3.DatabaseError as exc:
                raise AuditChainIntegrityError("sandbox_db_corrupt", broken_seq=1) from exc

        master_key = self.get_audit_master_key_locked()
        max_gen = self._gen_floor.get(sandbox_id, 1) - 1
        for p in self.v1_dir.glob(f"{sandbox_id}_*.db"):
            suf = p.stem[len(sandbox_id) + 1 :]
            if suf.isdigit():
                max_gen = max(max_gen, int(suf))
        gen = max_gen + 1
        db_path = self.v1_dir / f"{sandbox_id}_{gen}.db"
        tmp_path = self.v1_dir / f".init-{sandbox_id[:12]}-{gen}-{secrets.token_hex(4)}.db"
        genesis_tail_mac = compute_audit_tail_hmac(
            master_key,
            sandbox_id=sandbox_id,
            generation=gen,
            last_seq=0,
            last_hash=GENESIS_HASH,
        )
        init_conn = _open_strict_wal(tmp_path, create=True)
        try:
            init_conn.execute("BEGIN IMMEDIATE")
            for stmt in SCHEMA_STMTS:
                init_conn.execute(stmt)
            init_conn.execute(
                "INSERT INTO meta (id, schema_version, sandbox_id, generation, created_ms,"
                " expires_ms, closed_ms, hmac_key, last_audit_seq, last_audit_hash, tail_hmac)"
                " VALUES (1, 1, ?, ?, ?, ?, NULL, ?, 0, ?, ?)",
                (
                    sandbox_id,
                    gen,
                    ts_ms,
                    max(expires_ms, ts_ms + 1000),
                    secrets.token_bytes(32),
                    GENESIS_HASH,
                    genesis_tail_mac,
                ),
            )
            init_conn.execute("COMMIT")
            init_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except BaseException:
            if init_conn.in_transaction:
                init_conn.execute("ROLLBACK")
            init_conn.close()
            _unlink_db_bundle(tmp_path)
            raise
        init_conn.close()
        for suf in ("-wal", "-shm"):
            Path(str(tmp_path) + suf).unlink(missing_ok=True)
        os.replace(tmp_path, db_path)
        self._gen_floor[sandbox_id] = gen
        return gen, db_path, _open_strict_wal(db_path, create=True)
