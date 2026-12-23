"""Public API for pii_proxy.storage."""

from __future__ import annotations

from pii_proxy.storage.custom_ring import CustomHmacRing, CustomRingCapacityError
from pii_proxy.storage.preset_db import (
    GENESIS_HASH,
    AuditChainIntegrityError,
    PresetStore,
    build_session_authority,
    compute_audit_entry_hash,
    now_ms,
    verify_audit_chain,
)
from pii_proxy.storage.preset_ops import (
    read_sandbox_audit,
    record_preset_leak_blocked,
    record_preset_success,
    reset_sandbox_db,
    reveal_sandbox_vault,
    sweep_expired_dbs,
)

__all__ = [
    "GENESIS_HASH",
    "AuditChainIntegrityError",
    "CustomHmacRing",
    "CustomRingCapacityError",
    "PresetStore",
    "build_session_authority",
    "compute_audit_entry_hash",
    "now_ms",
    "read_sandbox_audit",
    "record_preset_leak_blocked",
    "record_preset_success",
    "reset_sandbox_db",
    "reveal_sandbox_vault",
    "sweep_expired_dbs",
    "verify_audit_chain",
]
