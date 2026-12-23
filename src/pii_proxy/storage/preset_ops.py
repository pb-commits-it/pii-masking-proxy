"""Transactional operations on PresetStore (run, fault block, audit read, reveal, reset, sweep)."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

from pii_proxy.engine.types import LeakGateBlocked, MaskResult
from pii_proxy.storage.preset_db import (
    GENESIS_HASH,
    AuditChainIntegrityError,
    PresetStore,
    _open_strict_wal,
    compute_audit_entry_hash,
    compute_audit_entry_hmac,
    compute_audit_tail_hmac,
    compute_preset_run_digest,
    compute_run_vault_digest,
    compute_vault_span_mac,
    verify_audit_chain,
)


def _is_busy_sqlite_error(exc: sqlite3.DatabaseError) -> bool:
    msg = str(exc).lower()
    return isinstance(exc, sqlite3.OperationalError) and ("locked" in msg or "busy" in msg)


def _verify_ledger_conn(
    conn: sqlite3.Connection,
    *,
    master_key: bytes,
    sandbox_id: str,
    generation: int,
) -> tuple[
    bool,
    int | None,
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[int, list[tuple[int, str, str, int, int, bytes, str]]],
]:
    """Verify hash links, per-row HMACs, tail_hmac anchor, preset_run rows, and vault_span rows."""
    meta_row = conn.execute(
        "SELECT hmac_key, last_audit_seq, last_audit_hash, tail_hmac, sandbox_id, generation"
        " FROM meta WHERE id = 1"
    ).fetchone()
    if meta_row is None or str(meta_row[4]) != sandbox_id or int(meta_row[5]) != generation:
        return False, 1, [], [], {}
    span_key = bytes(meta_row[0])
    expected_last_seq = int(meta_row[1])
    expected_last_hash = str(meta_row[2])
    stored_tail_hmac = str(meta_row[3])

    runs: list[dict[str, Any]] = [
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
    runs_by_seq = {int(r["run_seq"]): r for r in runs}

    all_span_rows = conn.execute(
        "SELECT run_seq, token, entity_class, byte_start, byte_end, surface_utf8, span_hmac"
        " FROM vault_span ORDER BY run_seq ASC, byte_start ASC, token ASC"
    ).fetchall()
    spans_by_run: dict[int, list[tuple[int, str, str, int, int, bytes, str]]] = defaultdict(list)
    span_tampered_run: int | None = None
    for s in all_span_rows:
        r_seq = int(s[0])
        tok = str(s[1])
        e_cls = str(s[2])
        b_start = int(s[3])
        b_end = int(s[4])
        surf_b = bytes(s[5])
        s_mac = str(s[6])
        spans_by_run[r_seq].append((r_seq, tok, e_cls, b_start, b_end, surf_b, s_mac))
        want_smac = compute_vault_span_mac(
            span_key,
            run_seq=r_seq,
            token=tok,
            entity_class=e_cls,
            byte_start=b_start,
            byte_end=b_end,
            surface_utf8=surf_b,
        )
        if not hmac.compare_digest(s_mac, want_smac) and span_tampered_run is None:
            span_tampered_run = r_seq

    raw_entries = conn.execute(
        "SELECT seq, ts_ms, run_seq, event_kind, actor_role, counts_json,"
        " payload_sha256, prev_hash, entry_hash, entry_hmac"
        " FROM audit_entry ORDER BY seq ASC"
    ).fetchall()
    entries: list[dict[str, Any]] = [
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
        for e in raw_entries
    ]

    ok, broken_seq = verify_audit_chain(entries)
    if ok:
        for e_raw in raw_entries:
            seq_i = int(e_raw[0])
            eh_s = str(e_raw[8])
            stored_mac = str(e_raw[9])
            want_mac = compute_audit_entry_hmac(
                master_key,
                sandbox_id=sandbox_id,
                generation=generation,
                seq=seq_i,
                entry_hash=eh_s,
            )
            if not hmac.compare_digest(stored_mac, want_mac):
                ok, broken_seq = False, seq_i
                break
    if ok:
        actual_tail = entries[-1]["entry_hash"] if entries else GENESIS_HASH
        want_tail_mac = compute_audit_tail_hmac(
            master_key,
            sandbox_id=sandbox_id,
            generation=generation,
            last_seq=expected_last_seq,
            last_hash=expected_last_hash,
        )
        if (
            len(entries) != expected_last_seq
            or actual_tail != expected_last_hash
            or not hmac.compare_digest(stored_tail_hmac, want_tail_mac)
        ):
            ok, broken_seq = False, len(entries) + 1
    if ok and span_tampered_run is not None:
        ref_seq = next(
            (int(e["seq"]) for e in entries if e["run_seq"] == span_tampered_run),
            1,
        )
        ok, broken_seq = False, ref_seq
    if ok:
        audited_runs: set[int] = set()
        for ent in entries:
            r_seq_opt = ent["run_seq"]
            if r_seq_opt is None:
                continue
            audited_runs.add(r_seq_opt)
            try:
                c_obj = json.loads(ent["counts_json"])
            except ValueError:
                ok, broken_seq = False, int(ent["seq"])
                break
            if ent["event_kind"] == "inbound_masked":
                want_vsha = compute_run_vault_digest(spans_by_run.get(r_seq_opt, []))
                if c_obj.get("vault_sha256") != want_vsha:
                    ok, broken_seq = False, int(ent["seq"])
                    break
            elif ent["event_kind"] in ("outbound_restored", "outbound_leak_blocked"):
                run_row = runs_by_seq.get(r_seq_opt)
                if run_row is None:
                    ok, broken_seq = False, int(ent["seq"])
                    break
                want_rsha = compute_preset_run_digest(
                    run_seq=int(run_row["run_seq"]),
                    preset_id=str(run_row["preset_id"]),
                    raw_sha256=str(run_row["raw_sha256"]),
                    masked_sha256=str(run_row["masked_sha256"]),
                    bundle_sha256=str(run_row["bundle_sha256"]),
                    restored_sha256=str(run_row["restored_sha256"]),
                    status=str(run_row["status"]),
                )
                if c_obj.get("run_sha256") != want_rsha:
                    ok, broken_seq = False, int(ent["seq"])
                    break
        if ok and (
            set(runs_by_seq) != audited_runs or not set(spans_by_run).issubset(audited_runs)
        ):
            ok, broken_seq = False, max(1, len(entries))
    return ok, broken_seq, runs, entries, spans_by_run


def _require_intact_ledger_before_append(
    conn: sqlite3.Connection,
    *,
    master_key: bytes,
    sandbox_id: str,
    generation: int,
) -> None:
    ok, broken_seq, _, _, _ = _verify_ledger_conn(
        conn,
        master_key=master_key,
        sandbox_id=sandbox_id,
        generation=generation,
    )
    if not ok:
        raise AuditChainIntegrityError("audit_chain_broken", broken_seq=broken_seq)


def _append_audit_row(
    conn: sqlite3.Connection,
    *,
    master_key: bytes,
    sandbox_id: str,
    generation: int,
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
    entry_hmac = compute_audit_entry_hmac(
        master_key,
        sandbox_id=sandbox_id,
        generation=generation,
        seq=seq,
        entry_hash=entry_hash,
    )
    tail_hmac = compute_audit_tail_hmac(
        master_key,
        sandbox_id=sandbox_id,
        generation=generation,
        last_seq=seq,
        last_hash=entry_hash,
    )
    conn.execute(
        "INSERT INTO audit_entry (seq, ts_ms, run_seq, event_kind, actor_role, counts_json,"
        " payload_sha256, prev_hash, entry_hash, entry_hmac) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
            entry_hmac,
        ),
    )
    conn.execute(
        "UPDATE meta SET last_audit_seq = ?, last_audit_hash = ?, tail_hmac = ? WHERE id = 1",
        (seq, entry_hash, tail_hmac),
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
        master_key = store.get_audit_master_key_locked()
        gen, _, conn = store._ensure_open_db_locked(sandbox_id, expires_ms, ts_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            _require_intact_ledger_before_append(
                conn, master_key=master_key, sandbox_id=sandbox_id, generation=gen
            )
            span_key = bytes(conn.execute("SELECT hmac_key FROM meta WHERE id = 1").fetchone()[0])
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
            span_tuples: list[tuple[int, str, str, int, int, bytes, str]] = []
            for sp in masked.spans:
                span_mac = compute_vault_span_mac(
                    span_key,
                    run_seq=run_seq,
                    token=sp.token,
                    entity_class=sp.entity_class,
                    byte_start=sp.start_byte,
                    byte_end=sp.end_byte,
                    surface_utf8=sp.surface_utf8,
                )
                span_tuples.append(
                    (
                        run_seq,
                        sp.token,
                        sp.entity_class,
                        sp.start_byte,
                        sp.end_byte,
                        sp.surface_utf8,
                        span_mac,
                    )
                )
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
                        span_mac,
                    ),
                )
            vault_sha = compute_run_vault_digest(span_tuples)
            run_sha = compute_preset_run_digest(
                run_seq=run_seq,
                preset_id=preset_id,
                raw_sha256=masked.raw_sha256,
                masked_sha256=masked.masked_sha256,
                bundle_sha256=bundle_sha256,
                restored_sha256=restored_sha256,
                status="completed",
            )
            e1 = _append_audit_row(
                conn,
                master_key=master_key,
                sandbox_id=sandbox_id,
                generation=gen,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind="inbound_masked",
                actor_role="adjuster",
                counts={
                    "preset_id": preset_id,
                    "spans": len(masked.spans),
                    "classes": masked.class_counts,
                    "vault_sha256": vault_sha,
                },
                payload_sha256=masked.raw_sha256,
            )
            e2 = _append_audit_row(
                conn,
                master_key=master_key,
                sandbox_id=sandbox_id,
                generation=gen,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind="outbound_leak_gate_passed",
                actor_role="proxy_gate",
                counts={"vault_canaries": len(masked.vault), "leaks": 0},
                payload_sha256=masked.masked_sha256,
            )
            e3 = _append_audit_row(
                conn,
                master_key=master_key,
                sandbox_id=sandbox_id,
                generation=gen,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind=replay_event_kind,
                actor_role="bundle_lookup",
                counts={"preset_id": preset_id, "bundle_sha256": bundle_sha256[:16]},
                payload_sha256=outbound_masked_sha256,
            )
            e4 = _append_audit_row(
                conn,
                master_key=master_key,
                sandbox_id=sandbox_id,
                generation=gen,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind="outbound_restored",
                actor_role="proxy_restore",
                counts={"resolved_tokens": resolved_tokens, "run_sha256": run_sha},
                payload_sha256=restored_sha256,
            )
            conn.execute("COMMIT")
            return {"generation": gen, "run_seq": run_seq, "audit_entries": [e1, e2, e3, e4]}
        except sqlite3.DatabaseError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            if _is_busy_sqlite_error(exc):
                raise
            raise AuditChainIntegrityError("sandbox_db_corrupt", broken_seq=1) from exc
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
        master_key = store.get_audit_master_key_locked()
        gen, _, conn = store._ensure_open_db_locked(sandbox_id, expires_ms, ts_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            _require_intact_ledger_before_append(
                conn, master_key=master_key, sandbox_id=sandbox_id, generation=gen
            )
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
            run_sha = compute_preset_run_digest(
                run_seq=run_seq,
                preset_id=preset_id,
                raw_sha256=masked.raw_sha256,
                masked_sha256=masked.masked_sha256,
                bundle_sha256="none",
                restored_sha256="none",
                status="blocked_fail_closed",
            )
            row = _append_audit_row(
                conn,
                master_key=master_key,
                sandbox_id=sandbox_id,
                generation=gen,
                ts_ms=ts_ms,
                run_seq=run_seq,
                event_kind="outbound_leak_blocked",
                actor_role="proxy_gate",
                counts={
                    "preset_id": preset_id,
                    "entity_class": leak_err.entity_class,
                    "rule_id": leak_err.residual_rule_id,
                    "run_sha256": run_sha,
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
        except sqlite3.DatabaseError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            if _is_busy_sqlite_error(exc):
                raise
            raise AuditChainIntegrityError("sandbox_db_corrupt", broken_seq=1) from exc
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
        master_key = store.get_audit_master_key_locked()
        try:
            conn = _open_strict_wal(db_path, create=False)
            try:
                ok, broken_seq, runs, entries, spans_by_run = _verify_ledger_conn(
                    conn,
                    master_key=master_key,
                    sandbox_id=sandbox_id,
                    generation=gen,
                )
            finally:
                conn.close()
        except sqlite3.DatabaseError as exc:
            if _is_busy_sqlite_error(exc):
                raise
            return {
                "allocated": True,
                "generation": gen,
                "chain_verified": False,
                "broken_seq": 1,
                "preset_runs": [],
                "vault_spans": [],
                "audit_entries": [],
            }

        target_run = run_seq if run_seq is not None else (runs[-1]["run_seq"] if runs else 0)
        spans = [
            {
                "run_seq": s[0],
                "token": s[1],
                "entity_class": s[2],
                "byte_start": s[3],
                "byte_end": s[4],
                "span_hmac": s[6],
                "redacted": True,
            }
            for s in spans_by_run.get(int(target_run), [])
        ]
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
        master_key = store.get_audit_master_key_locked()
        try:
            conn = _open_strict_wal(db_path, create=True)
        except sqlite3.DatabaseError as exc:
            if _is_busy_sqlite_error(exc):
                raise
            raise AuditChainIntegrityError("sandbox_db_corrupt", broken_seq=1) from exc
        try:
            conn.execute("BEGIN IMMEDIATE")
            _require_intact_ledger_before_append(
                conn, master_key=master_key, sandbox_id=sandbox_id, generation=gen
            )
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
            span_tuples = [
                (int(r[0]), str(r[1]), str(r[2]), int(r[3]), int(r[4]), bytes(r[5]), str(r[6]))
                for r in rows
            ]
            reveal_vault_sha = compute_run_vault_digest(span_tuples)
            audit_row = _append_audit_row(
                conn,
                master_key=master_key,
                sandbox_id=sandbox_id,
                generation=gen,
                ts_ms=ts_ms,
                run_seq=target,
                event_kind="vault_reveal_requested",
                actor_role="supervisor",
                counts={"revealed_spans": len(rows), "run_seq": target},
                payload_sha256=hashlib.sha256(
                    f"reveal:{target}:{len(rows)}:{reveal_vault_sha}".encode()
                ).hexdigest(),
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
        except sqlite3.DatabaseError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            if _is_busy_sqlite_error(exc):
                raise
            raise AuditChainIntegrityError("sandbox_db_corrupt", broken_seq=1) from exc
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
            p.unlink(missing_ok=True)


def reset_sandbox_db(store: PresetStore, *, sandbox_id: str, ts_ms: int) -> int:
    store.validate_sandbox_id(sandbox_id)
    with store._lock:
        active = store._find_active_db_locked(sandbox_id, ts_ms)
        if active is None:
            next_gen = store._gen_floor.get(sandbox_id, 1) + 1
            store._gen_floor[sandbox_id] = next_gen
            return next_gen
        gen, db_path = active
        try:
            conn = _open_strict_wal(db_path, create=True)
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("UPDATE meta SET closed_ms = ? WHERE id = 1", (ts_ms,))
                conn.execute("COMMIT")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()
        except sqlite3.DatabaseError as exc:
            if _is_busy_sqlite_error(exc):
                raise
            logging.getLogger("pii_proxy.storage").warning(
                "Unlinking corrupt sandbox DB on reset: %s (%s)",
                db_path.name,
                type(exc).__name__,
            )
        _unlink_db_files(db_path)
        store._gen_floor[sandbox_id] = gen + 1
        return gen + 1


def sweep_expired_dbs(store: PresetStore, *, ts_ms: int) -> int:
    with store._lock:
        if not store.v1_dir.is_dir():
            return 0
        removed = 0
        for db_path in list(store.v1_dir.glob("*.db")):
            if db_path.name.startswith(".init-"):
                continue
            try:
                if db_path.stat().st_size == 0:
                    _unlink_db_files(db_path)
                    removed += 1
                    continue
            except OSError:
                continue
            expired = False
            try:
                conn = _open_strict_wal(db_path, create=True)
                try:
                    row = conn.execute(
                        "SELECT expires_ms, closed_ms FROM meta WHERE id = 1"
                    ).fetchone()
                    if row is None or row[1] is not None or int(row[0]) <= ts_ms:
                        expired = True
                        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                finally:
                    conn.close()
            except sqlite3.DatabaseError as exc:
                if _is_busy_sqlite_error(exc):
                    continue
                logging.getLogger("pii_proxy.storage").warning(
                    "Sweeping corrupt sandbox DB: %s (%s)", db_path.name, type(exc).__name__
                )
                expired = True
            if expired:
                _unlink_db_files(db_path)
                removed += 1
        return removed
