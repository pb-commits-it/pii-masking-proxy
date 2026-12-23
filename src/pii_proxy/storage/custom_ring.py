"""Bounded RAM-only ephemeral HMAC audit ring for visitor custom text (docs/adr/004)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


class CustomRingCapacityError(Exception):
    """Raised before allocation when concurrent custom sessions exceed RAM ring capacity."""

    http_status = 429
    error_code = "custom_ring_capacity_exceeded"


@dataclass(slots=True)
class _SessionSlot:
    generation: int
    ephemeral_key: bytes
    expires_ms: int
    next_seq: int
    entries: deque[dict[str, Any]]


class CustomHmacRing:
    """In-memory ring storing ONLY counts, classes, and ephemeral-keyed HMACs (zero plaintext)."""

    def __init__(
        self,
        *,
        max_sessions: int = 128,
        max_entries_per_session: int = 16,
        ttl_ms: int = 300_000,
    ) -> None:
        self.max_sessions = max_sessions
        self.max_entries_per_session = max_entries_per_session
        self.ttl_ms = ttl_ms
        self._lock = threading.Lock()
        self._slots: dict[str, _SessionSlot] = {}

    def _evict_expired_locked(self, now_ms: int) -> int:
        dead = [sid for sid, slot in self._slots.items() if slot.expires_ms <= now_ms]
        for sid in dead:
            del self._slots[sid]
        return len(dead)

    def record_custom_event(
        self,
        *,
        sandbox_id: str,
        generation: int,
        lease_expires_ms: int,
        now_ms: int,
        status: str,
        input_bytes: int,
        class_counts: Mapping[str, int],
        vault_for_hmac: Mapping[str, bytes],
        roundtrip_verified: bool,
    ) -> dict[str, Any]:
        """Compute keyed HMACs over local vault values without retaining any surface bytes."""
        eff_exp = min(lease_expires_ms, now_ms + self.ttl_ms)
        with self._lock:
            self._evict_expired_locked(now_ms)
            slot = self._slots.get(sandbox_id)
            if slot is None or slot.generation != generation:
                if slot is None and len(self._slots) >= self.max_sessions:
                    raise CustomRingCapacityError("RAM custom ring session cap reached")
                slot = _SessionSlot(
                    generation=generation,
                    ephemeral_key=secrets.token_bytes(32),
                    expires_ms=eff_exp,
                    next_seq=1,
                    entries=deque(maxlen=self.max_entries_per_session),
                )
                self._slots[sandbox_id] = slot
            else:
                slot.expires_ms = eff_exp

            key = slot.ephemeral_key
            token_hmacs: list[dict[str, str]] = []
            for tok, surface in vault_for_hmac.items():
                cls = tok[1:].split("_", 1)[0]
                mac = hmac.new(key, surface, hashlib.sha256).hexdigest()[:16]
                token_hmacs.append(
                    {"token": tok, "entity_class": cls, "hmac": f"hmac_sha256:{mac}"}
                )

            entry: dict[str, Any] = {
                "seq": slot.next_seq,
                "ts_ms": now_ms,
                "status": status,
                "input_bytes": int(input_bytes),
                "total_tokens": len(token_hmacs),
                "class_counts": {str(k): int(v) for k, v in class_counts.items()},
                "token_hmacs": token_hmacs,
                "roundtrip_verified": bool(roundtrip_verified),
                "persisted_to_disk": False,
            }
            slot.next_seq += 1
            slot.entries.append(entry)
            return dict(entry)

    def read_summary(self, sandbox_id: str, now_ms: int) -> dict[str, Any]:
        """Zero-allocation read of non-identifying RAM ring metadata for sandbox_id."""
        with self._lock:
            slot = self._slots.get(sandbox_id)
            if slot is None or slot.expires_ms <= now_ms:
                return {"active": False, "entry_count": 0, "entries": []}
            return {
                "active": True,
                "generation": slot.generation,
                "expires_ms": slot.expires_ms,
                "entry_count": len(slot.entries),
                "entries": [dict(e) for e in slot.entries],
            }

    def purge_sandbox(self, sandbox_id: str) -> None:
        with self._lock:
            self._slots.pop(sandbox_id, None)

    def sweep(self, now_ms: int) -> int:
        with self._lock:
            return self._evict_expired_locked(now_ms)

    def snapshot_all_for_test(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            return {sid: [dict(e) for e in s.entries] for sid, s in self._slots.items()}
