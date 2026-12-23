"""Slice 4 storage, strict Path A vs Path B separation, zero-persistence, and isolation tests."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

import httpx
import pytest

from pii_proxy.app import ProxySettings, create_app
from pii_proxy.serve import is_loopback_host
from pii_proxy.storage import (
    CustomHmacRing,
    PresetStore,
    build_session_authority,
    verify_audit_chain,
)

ORIGIN = "http://localhost:8706"
API = "/claims/pii-masking-proxy/api/v1"


@pytest.mark.asyncio
async def test_zero_get_allocation_and_origin_enforcement(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    authority = build_session_authority(state_dir, origin=ORIGIN, secure_cookie=False)
    store = PresetStore(state_dir / "v1")
    ring = CustomHmacRing()
    app = create_app(
        ProxySettings(origin=ORIGIN, trust_forwarded_headers=False),
        preset_store=store,
        custom_ring=ring,
        authority=authority,
    )
    try:
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 51000))
        async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
            r_state = await client.get(f"{API}/state")
            assert r_state.status_code == 200
            assert "set-cookie" not in {k.lower() for k in r_state.headers}
            assert not (state_dir / "v1").exists()

            r_aud = await client.get(f"{API}/audit")
            assert r_aud.status_code == 200
            assert r_aud.json()["audit_entries"] == []
            assert not (state_dir / "v1").exists()

            # Missing or mismatched Origin on POST -> 403 before allocation
            r_no_orig = await client.post(f"{API}/presets/P-04/run")
            assert r_no_orig.status_code == 403
            r_bad_orig = await client.post(
                f"{API}/presets/P-04/run", headers={"Origin": "https://evil.example"}
            )
            assert r_bad_orig.status_code == 403
            assert not (state_dir / "v1").exists()
    finally:
        authority.close()


@pytest.mark.asyncio
async def test_path_b_custom_mask_preview_zero_persistence_and_2kib_cap(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    state_dir = tmp_path / "state"
    tmp_watch = tmp_path / "tmp_watch"
    tmp_watch.mkdir()
    authority = build_session_authority(state_dir, origin=ORIGIN, secure_cookie=False)
    store = PresetStore(state_dir / "v1")
    ring = CustomHmacRing()
    app = create_app(
        ProxySettings(origin=ORIGIN, trust_forwarded_headers=False),
        preset_store=store,
        custom_ring=ring,
        authority=authority,
    )
    canary_secret = "Clara H. Lindstrom"
    canary_ssn = "472-00-6104"
    payload = (
        f"Claim WGM-CLM-2026-55102: Insured {canary_secret} (DOB 1984-07-19, SSN {canary_ssn}) "
        "called from (414) 555-0177 and clara.lindstrom@example.invalid. Literal: [SSN_01]."
    )

    caplog.set_level(logging.DEBUG)
    old_tempdir = tempfile.tempdir
    tempfile.tempdir = str(tmp_watch)
    try:
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 51001))
        async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
            # 1. Oversized 2,049-byte raw body rejected with 413 + no-store before parse
            oversized = b"A" * 2049
            r_big = await client.post(
                f"{API}/custom/mask-preview",
                content=oversized,
                headers={"Origin": ORIGIN, "Content-Type": "text/plain; charset=utf-8"},
            )
            assert r_big.status_code == 413
            assert r_big.headers.get("cache-control") == "no-store"
            assert not (state_dir / "v1").exists()

            # 2. Valid <= 2,048 B custom preview
            r_ok = await client.post(
                f"{API}/custom/mask-preview",
                json={"text": payload},
                headers={"Origin": ORIGIN},
            )
            assert r_ok.status_code == 200
            assert r_ok.headers.get("cache-control") == "no-store"
            body = r_ok.json()
            assert body["not_a_model_run"] is True
            assert body["roundtrip_exact"] is True
            assert "[PER_01]" in body["masked_text"]
            assert "[\\SSN_01]" in body["masked_text"]
            assert canary_secret not in body["masked_text"]
            assert canary_secret in body["restored_rules_output"]

            # 3. Malformed UTF-8 rejected with 400 + no-store
            r_bad = await client.post(
                f"{API}/custom/mask-preview",
                content=b"\xff\xfeinvalid-utf8",
                headers={"Origin": ORIGIN, "Content-Type": "text/plain"},
            )
            assert r_bad.status_code == 400
            assert r_bad.headers.get("cache-control") == "no-store"

            # Prove ZERO SQLite vault files, ZERO temp files, ZERO canary bytes on disk or logs
            assert not (state_dir / "v1").exists()
            assert list(tmp_watch.iterdir()) == []
            for p in state_dir.rglob("*"):
                if p.is_file():
                    raw_disk = p.read_bytes()
                    assert canary_secret.encode("utf-8") not in raw_disk
                    assert canary_ssn.encode("utf-8") not in raw_disk
            assert canary_secret not in caplog.text
            assert canary_ssn not in caplog.text

            # Prove RAM ring holds only counts and keyed HMACs, zero plaintext
            ring_dump = str(ring.snapshot_all_for_test())
            assert canary_secret not in ring_dump
            assert canary_ssn not in ring_dump
            assert "hmac_sha256:" in ring_dump
    finally:
        tempfile.tempdir = old_tempdir
        authority.close()


@pytest.mark.asyncio
async def test_path_a_preset_vault_hash_chain_reveal_fault_and_isolation(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    store = PresetStore(state_dir / "v1")
    ring = CustomHmacRing()
    sb_a = "a" * 64
    sb_b = "b" * 64
    lease_str = "9999999999999"
    app = create_app(
        ProxySettings(origin=ORIGIN, trust_forwarded_headers=True),
        preset_store=store,
        custom_ring=ring,
        authority=None,
    )
    headers_a = {"Origin": ORIGIN, "X-Field-Sandbox": sb_a, "X-Field-Lease": lease_str}
    headers_b = {"Origin": ORIGIN, "X-Field-Sandbox": sb_b, "X-Field-Lease": lease_str}

    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 51002))
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
        # Run P-04 in sandbox A
        r_run = await client.post(f"{API}/presets/P-04/run", json={}, headers=headers_a)
        assert r_run.status_code == 200
        run_data = r_run.json()
        assert run_data["preset_id"] == "P-04"
        assert run_data["roundtrip_exact"] is True
        assert "Elena V. Marlowe" not in run_data["masked_text"]
        assert "Elena V. Marlowe" in run_data["restored_note"]

        # Sandbox B sees empty audit log (strict cross-sandbox isolation)
        r_aud_b = await client.get(f"{API}/audit", headers=headers_b)
        assert r_aud_b.status_code == 200
        assert r_aud_b.json()["audit_entries"] == []

        # Sandbox A adjuster audit view omits raw surface_utf8
        r_aud_a = await client.get(f"{API}/audit", headers=headers_a)
        aud_a = r_aud_a.json()
        assert aud_a["chain_verified"] is True
        assert len(aud_a["audit_entries"]) == 4
        assert all("surface_text" not in sp for sp in aud_a["vault_spans"])
        assert all(sp["span_hmac"].startswith("hmac_sha256:") for sp in aud_a["vault_spans"])

        # Supervisor reveal appends #005 vault_reveal_requested under BEGIN IMMEDIATE
        r_rev = await client.post(
            f"{API}/audit/reveal", json={"role": "supervisor", "run_seq": 1}, headers=headers_a
        )
        assert r_rev.status_code == 200
        rev_data = r_rev.json()
        assert any(sp["surface_text"] == "Elena V. Marlowe" for sp in rev_data["vault_spans"])

        # Fault-injection run appends #006/#007 outbound_leak_blocked receipt and returns 422
        r_fault = await client.post(
            f"{API}/presets/P-04/run",
            json={"fault_control": "CLM-FAULT-09"},
            headers=headers_a,
        )
        assert r_fault.status_code == 422
        fault_body = r_fault.json()
        assert fault_body["error_code"] == "outbound_leak_blocked"
        assert fault_body["bytes_crossed_model_boundary"] == 0
        assert fault_body["raw_identifier_logged"] is False

        r_aud_after = await client.get(f"{API}/audit", headers=headers_a)
        entries = r_aud_after.json()["audit_entries"]
        ok_chain, bad_seq = verify_audit_chain(entries)
        assert ok_chain is True and bad_seq is None
        # Tampering 1 byte in memory invalidates chain verification
        tampered = [dict(e) for e in entries]
        tampered[2]["event_kind"] = "tampered_kind"
        ok_bad, broken_at = verify_audit_chain(tampered)
        assert ok_bad is False and broken_at == 3

        # Reset closes & sweeps sandbox A generation cleanly
        r_rst = await client.post(f"{API}/reset", json={}, headers=headers_a)
        assert r_rst.status_code == 200
        r_aud_empty = await client.get(f"{API}/audit", headers=headers_a)
        assert r_aud_empty.json()["audit_entries"] == []

    assert is_loopback_host("127.0.0.1") is True
    assert is_loopback_host("localhost") is True
    assert is_loopback_host("0.0.0.0") is False
