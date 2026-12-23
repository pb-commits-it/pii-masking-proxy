"""Transactional operations on PresetStore (run, fault block, audit read, reveal, reset, sweep)."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from pathlib import Path
from typing import Any

from pii_proxy.engine.types import LeakGateBlocked, MaskResult
from pii_proxy.storage.preset_db import (
    GENESIS_HASH,
    PresetStore,
    _open_strict_wal,
    compute_audit_entry_hash,
    verify_audit_chain,
)


def _append_audit_row(
    conn: sqlite3.Connection,
    *,
    ts_ms: int,
    run_seq: int | None,
    event_kind: str,
    actor_role: str,
    counts: dict[str, Any],
    payload_sha256: str,
) -> dict[str, Any]:
    last = conn.execute(
        "SELECT seq, entry_hash FROM audit_entry ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    seq = 1 if last is None else int(last[0]) + 1
    prev_hash = GENESIS_HASH if last is None else str(last[1])
    counts_json = json.dumps(counts, sort_keys=True, separators=(",", ":"))
    entry_hash = compute_audit_entry_hash(
        seq=seq,
        ts_ms=ts_ms,
        run_seq=run_seq,
        event_kind=event_kind,
        actor_role=actor_role,
        counts_json=counts_json,
        payload_sha256=payload_sha256,
        prev_hash=prev_hash,
    )
    conn.execute(
        "INSERT INTO audit_entry (seq, ts_ms, run_seq, event_kind, actor_role, counts_json,"
        " payload_sha256, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            seq,
            ts_ms,
            run_seq,
            event_kind,
            actor_role,
            counts_json,
            payload_sha256,
            prev_hash,
            entry_hash,
        ),
    )
    return {
        "seq": seq,
        "ts_ms": ts_ms,
        "run_seq": run_seq,
        "event_kind": event_kind,
        "actor_role": actor_role,
        "counts_json": counts_json,
        "payload_sha256": payload_sha256,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def record_preset_success(
    store: PresetStore,
    *,
    sandbox_id: str,
    expires_ms: int,
    ts_ms: int,
    preset_id: str,
    masked: MaskResult,
    bundle_sha256: str,
    outbound_masked_sha256: str,
    restored_sha256: str,
    resolved_tokens: int,
    replay_event_kind: str = "recorded_model_replayed",
) -> dict[str, Any]:
    store.validate_sandbox_id(sandbox_id)
    with store._lock:
        gen, _, conn = store._ensure_open_db_locked(sandbox_id, expires_ms, ts_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            hmac_key = bytes(conn.execute("SELECT hmac_key FROM meta WHERE id = 1").fetchone()[0])
            last_run = conn.execute("SELECT COALESCE(MAX(run_seq), 0) FROM preset_run").fetchone()[
                0
            ]
            run_seq = int(last_run) + 1
            conn.execute(
                "INSERT INTO preset_run (run_seq, preset_id, raw_sha256, masked_sha256,"
                " bundle_sha256, restored_sha256, status, created_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, 'completed', ?)",
                (
                    run_seq,
                    preset_id,
                    masked.raw_sha256,
                    masked.masked_sha256,
                    bundle_sha256,
                    restored_sha256,
                    ts_ms,
                ),
            )
            for sp in masked.spans:
                mac = hmac.new(hmac_key, sp.surface_utf8, hashlib.sha256).hexdigest()[:16]
                conn.execute(
                    "INSERT INTO vault_span (run_seq, token, entity_class, byte_start, byte_end,"
                    " surface_utf8, span_hmac) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        run_seq,
                        sp.token,
                        sp.entity_class,
                        sp.start_byte,
                        sp.end_byte,
                        sp.surface_utf8,
                        f"hmac_sha256:{mac}",
                    ),
                )
            e1 = _append_audit_row(
                conn,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind="inbound_masked",
                actor_role="adjuster",
                counts={
                    "preset_id": preset_id,
                    "spans": len(masked.spans),
                    "classes": masked.class_counts,
                },
                payload_sha256=masked.raw_sha256,
            )
            e2 = _append_audit_row(
                conn,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind="outbound_leak_gate_passed",
                actor_role="proxy_gate",
                counts={"vault_canaries": len(masked.vault), "leaks": 0},
                payload_sha256=masked.masked_sha256,
            )
            e3 = _append_audit_row(
                conn,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind=replay_event_kind,
                actor_role="bundle_lookup",
                counts={"preset_id": preset_id, "bundle_sha256": bundle_sha256[:16]},
                payload_sha256=outbound_masked_sha256,
            )
            e4 = _append_audit_row(
                conn,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind="outbound_restored",
                actor_role="proxy_restore",
                counts={"resolved_tokens": resolved_tokens},
                payload_sha256=restored_sha256,
            )
            conn.execute("COMMIT")
            return {"generation": gen, "run_seq": run_seq, "audit_entries": [e1, e2, e3, e4]}
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def record_preset_leak_blocked(
    store: PresetStore,
    *,
    sandbox_id: str,
    expires_ms: int,
    ts_ms: int,
    preset_id: str,
    masked: MaskResult,
    leak_err: LeakGateBlocked,
) -> dict[str, Any]:
    store.validate_sandbox_id(sandbox_id)
    with store._lock:
        _, _, conn = store._ensure_open_db_locked(sandbox_id, expires_ms, ts_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            last_run = conn.execute("SELECT COALESCE(MAX(run_seq), 0) FROM preset_run").fetchone()[
                0
            ]
            run_seq = int(last_run) + 1
            conn.execute(
                "INSERT INTO preset_run (run_seq, preset_id, raw_sha256, masked_sha256,"
                " bundle_sha256, restored_sha256, status, created_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, 'blocked_fail_closed', ?)",
                (
                    run_seq,
                    preset_id,
                    masked.raw_sha256,
                    masked.masked_sha256,
                    "none",
                    "none",
                    ts_ms,
                ),
            )
            row = _append_audit_row(
                conn,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind="outbound_leak_blocked",
                actor_role="proxy_gate",
                counts={
                    "preset_id": preset_id,
                    "entity_class": leak_err.entity_class,
                    "rule_id": leak_err.residual_rule_id,
                },
                payload_sha256=masked.masked_sha256,
            )
            conn.execute("COMMIT")
            return leak_err.to_receipt_dict(
                seq=int(row["seq"]),
                preset_id=preset_id,
                prev_hash=str(row["prev_hash"]),
                entry_hash=str(row["entry_hash"]),
            )
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def read_sandbox_audit(
    store: PresetStore, *, sandbox_id: str, ts_ms: int, run_seq: int | None = None
) -> dict[str, Any]:
    store.validate_sandbox_id(sandbox_id)
    with store._lock:
        active = store._find_active_db_locked(sandbox_id, ts_ms)
        if active is None:
            return {
                "allocated": False,
                "generation": store._gen_floor.get(sandbox_id, 1),
                "chain_verified": True,
                "broken_seq": None,
                "preset_runs": [],
                "vault_spans": [],
                "audit_entries": [],
            }
        gen, db_path = active
        conn = _open_strict_wal(db_path, create=False)
        try:
            runs = [
                {
                    "run_seq": int(r[0]),
                    "preset_id": str(r[1]),
                    "raw_sha256": str(r[2]),
                    "masked_sha256": str(r[3]),
                    "bundle_sha256": str(r[4]),
                    "restored_sha256": str(r[5]),
                    "status": str(r[6]),
                    "created_ms": int(r[7]),
                }
                for r in conn.execute("SELECT * FROM preset_run ORDER BY run_seq ASC").fetchall()
            ]
            target_run = run_seq if run_seq is not None else (runs[-1]["run_seq"] if runs else 0)
            spans = [
                {
                    "run_seq": int(s[0]),
                    "token": str(s[1]),
                    "entity_class": str(s[2]),
                    "byte_start": int(s[3]),
                    "byte_end": int(s[4]),
                    "span_hmac": str(s[5]),
                    "redacted": True,
                }
                for s in conn.execute(
                    "SELECT run_seq, token, entity_class, byte_start, byte_end, span_hmac"
                    " FROM vault_span WHERE run_seq = ? ORDER BY byte_start ASC",
                    (target_run,),
                ).fetchall()
            ]
            entries = [
                {
                    "seq": int(e[0]),
                    "ts_ms": int(e[1]),
                    "run_seq": int(e[2]) if e[2] is not None else None,
                    "event_kind": str(e[3]),
                    "actor_role": str(e[4]),
                    "counts_json": str(e[5]),
                    "payload_sha256": str(e[6]),
                    "prev_hash": str(e[7]),
                    "entry_hash": str(e[8]),
                }
                for e in conn.execute("SELECT * FROM audit_entry ORDER BY seq ASC").fetchall()
            ]
        finally:
            conn.close()
        ok, broken_seq = verify_audit_chain(entries)
        return {
            "allocated": True,
            "generation": gen,
            "chain_verified": ok,
            "broken_seq": broken_seq,
            "preset_runs": runs,
            "vault_spans": spans,
            "audit_entries": entries,
        }


def reveal_sandbox_vault(
    store: PresetStore, *, sandbox_id: str, ts_ms: int, run_seq: int | None = None
) -> dict[str, Any] | None:
    store.validate_sandbox_id(sandbox_id)
    with store._lock:
        active = store._find_active_db_locked(sandbox_id, ts_ms)
        if active is None:
            return None
        gen, db_path = active
        conn = _open_strict_wal(db_path, create=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            target = run_seq
            if target is None:
                row_max = conn.execute("SELECT MAX(run_seq) FROM vault_span").fetchone()
                target = int(row_max[0]) if row_max and row_max[0] is not None else 0
            rows = conn.execute(
                "SELECT run_seq, token, entity_class, byte_start, byte_end, surface_utf8, span_hmac"
                " FROM vault_span WHERE run_seq = ? ORDER BY byte_start ASC",
                (target,),
            ).fetchall()
            if not rows:
                conn.execute("ROLLBACK")
                return None
            audit_row = _append_audit_row(
                conn,
                ts_ms=ts_ms,
                run_seq=target,
                event_kind="vault_reveal_requested",
                actor_role="supervisor",
                counts={"revealed_spans": len(rows), "run_seq": target},
                payload_sha256=hashlib.sha256(f"reveal:{target}:{len(rows)}".encode()).hexdigest(),
            )
            conn.execute("COMMIT")
            return {
                "generation": gen,
                "run_seq": target,
                "audit_entry": audit_row,
                "vault_spans": [
                    {
                        "run_seq": int(r[0]),
                        "token": str(r[1]),
                        "entity_class": str(r[2]),
                        "byte_start": int(r[3]),
                        "byte_end": int(r[4]),
                        "surface_text": bytes(r[5]).decode("utf-8"),
                        "span_hmac": str(r[6]),
                        "redacted": False,
                    }
                    for r in rows
                ],
            }
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def _unlink_db_files(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink()


def reset_sandbox_db(store: PresetStore, *, sandbox_id: str, ts_ms: int) -> int:
    store.validate_sandbox_id(sandbox_id)
    with store._lock:
        active = store._find_active_db_locked(sandbox_id, ts_ms)
        if active is None:
            next_gen = store._gen_floor.get(sandbox_id, 1) + 1
            store._gen_floor[sandbox_id] = next_gen
            return next_gen
        gen, db_path = active
        conn = _open_strict_wal(db_path, create=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE meta SET closed_ms = ? WHERE id = 1", (ts_ms,))
            conn.execute("COMMIT")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()
        _unlink_db_files(db_path)
        store._gen_floor[sandbox_id] = gen + 1
        return gen + 1


def sweep_expired_dbs(store: PresetStore, *, ts_ms: int) -> int:
    with store._lock:
        if not store.v1_dir.is_dir():
            return 0
        removed = 0
        for db_path in list(store.v1_dir.glob("*.db")):
            conn = _open_strict_wal(db_path, create=True)
            expired = False
            try:
                row = conn.execute("SELECT expires_ms, closed_ms FROM meta WHERE id = 1").fetchone()
                if row is None or row[1] is not None or int(row[0]) <= ts_ms:
                    expired = True
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()
            if expired:
                _unlink_db_files(db_path)
                removed += 1
        return removed
