"""HTTP handlers splitting Path A (preset SQLite vault) and Path B (<=2 KiB RAM-only custom)."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import logging
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

from pii_proxy._vendor.fieldkit_session import COOKIE, Refused, RegistryBusy, SessionAuthority
from pii_proxy.bundle_runtime import load_bundle_index, resolve_safe_web_file
from pii_proxy.engine import (
    LeakGateBlocked,
    RestorationError,
    build_rules_summary,
    leak_gate,
    mask_bytes,
    restore_outbound_with_count,
    verify_input_roundtrip,
)
from pii_proxy.storage import (
    AuditChainIntegrityError,
    CustomHmacRing,
    CustomRingCapacityError,
    PresetStore,
    now_ms,
    read_sandbox_audit,
    record_preset_leak_blocked,
    record_preset_success,
    reset_sandbox_db,
    reveal_sandbox_vault,
)

API_PREFIX = "/claims/pii-masking-proxy/api/v1"
ROUTE_PREFIX = "/claims/pii-masking-proxy"
CUSTOM_BODY_CEILING_BYTES = 2048
STRICT_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';"
    " font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none';"
    " frame-ancestors 'none'"
)
SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": STRICT_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
NO_STORE_HEADERS = {"Cache-Control": "no-store", **SECURITY_HEADERS}


@dataclass(frozen=True, slots=True)
class ProxySettings:
    origin: str
    trust_forwarded_headers: bool = False
    web_dir: Path | None = None
    bundles_dir: Path | None = None


def _json_no_store(payload: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(payload, status_code=status_code, headers=dict(NO_STORE_HEADERS))


def _resolve_read_session(
    req: Request, settings: ProxySettings, authority: SessionAuthority | None, ts_ms: int
) -> tuple[str, int] | None:
    if settings.trust_forwarded_headers:
        sb = req.headers.get("x-field-sandbox", "").strip()
        lease_s = req.headers.get("x-field-lease", "").strip()
        if len(sb) == 64 and lease_s.isdigit() and int(lease_s) > ts_ms:
            try:
                PresetStore.validate_sandbox_id(sb)
            except ValueError:
                return None
            return sb, int(lease_s)
        return None
    if authority is None:
        return None
    return authority.session(req.cookies.get(COOKIE), ts_ms)


def _authorize_mutation(
    req: Request, settings: ProxySettings, authority: SessionAuthority | None, ts_ms: int
) -> tuple[str, int, str | None] | JSONResponse:
    origin = req.headers.get("origin")
    if origin != settings.origin:
        return _json_no_store({"error": "origin_not_allowed"}, status_code=403)
    if settings.trust_forwarded_headers:
        sess = _resolve_read_session(req, settings, None, ts_ms)
        if sess is None:
            return _json_no_store({"error": "session_required"}, status_code=401)
        try:
            PresetStore.validate_sandbox_id(sess[0])
        except ValueError:
            return _json_no_store({"error": "invalid_sandbox"}, status_code=401)
        return sess[0], sess[1], None
    if authority is None:
        return _json_no_store({"error": "session_authority_unavailable"}, status_code=503)
    client_ip = req.client.host if req.client else "127.0.0.1"
    try:
        minted = authority.mint(
            origin=origin,
            address=client_ip,
            presented=req.cookies.get(COOKIE),
            now_ms=ts_ms,
        )
    except Refused as exc:
        return _json_no_store({"error": exc.reason}, status_code=exc.status)
    except RegistryBusy:
        return _json_no_store({"error": "session_registry_busy"}, status_code=503)
    set_cookie = authority.cookie(minted.token) if minted.token is not None else None
    return minted.session_hash, minted.expires_ms, set_cookie


async def _read_bounded_body(req: Request, max_bytes: int) -> bytes | None:
    cl = req.headers.get("content-length")
    if cl is not None and (not cl.isdigit() or int(cl) > max_bytes):
        return None
    buf = bytearray()
    async for chunk in req.stream():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None
    return bytes(buf)


def create_app(
    settings: ProxySettings,
    *,
    preset_store: PresetStore,
    custom_ring: CustomHmacRing,
    authority: SessionAuthority | None = None,
    lifespan: Callable[[FastAPI], AbstractAsyncContextManager[None]] | None = None,
) -> FastAPI:
    presets_by_id, bundle_info = load_bundle_index(settings.bundles_dir)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.middleware("http")
    async def attach_security_headers(req: Request, call_next: Any) -> Response:
        try:
            resp: Response = await call_next(req)
        except Exception as exc:
            logging.getLogger("pii_proxy.app").error(
                "Unhandled request error: %s", type(exc).__name__
            )
            return _json_no_store({"error": "internal_error"}, status_code=500)
        for hdr_k, hdr_v in SECURITY_HEADERS.items():
            resp.headers.setdefault(hdr_k, hdr_v)
        return resp

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return _json_no_store({"status": "ok", "service": "pii-masking-proxy"})

    @app.get(f"{API_PREFIX}/state")
    async def get_state(req: Request) -> JSONResponse:
        ts = now_ms()
        sess = await asyncio.to_thread(_resolve_read_session, req, settings, authority, ts)
        audit_count = 0
        gen = 1
        custom_summary: dict[str, Any] = {"active": False, "entry_count": 0}
        if sess is not None:
            try:
                snap = await asyncio.to_thread(
                    read_sandbox_audit, preset_store, sandbox_id=sess[0], ts_ms=ts
                )
            except AuditChainIntegrityError as chain_err:
                return _json_no_store({"error": chain_err.error_code}, status_code=503)
            audit_count = len(snap["audit_entries"])
            gen = int(snap["generation"])
            custom_raw = custom_ring.read_summary(sess[0], ts)
            custom_summary = {
                "active": custom_raw["active"],
                "entry_count": custom_raw["entry_count"],
            }
        return _json_no_store(
            {
                "live_sandbox": True,
                "session_present": sess is not None,
                "generation": gen,
                "audit_entry_count": audit_count,
                "custom_ring": custom_summary,
                "custom_ceiling_bytes": CUSTOM_BODY_CEILING_BYTES,
                "bundle": {
                    "bundle_sha256": bundle_info.bundle_sha256,
                    "schema": bundle_info.schema,
                    "recorded": bundle_info.recorded,
                    "label": bundle_info.label,
                },
                "presets": [
                    {"preset_id": pid, "stratum": d.stratum, "title": d.title}
                    for pid, d in presets_by_id.items()
                ],
            }
        )

    @app.get(f"{API_PREFIX}/audit")
    async def get_audit(req: Request, run_seq: int | None = None) -> JSONResponse:
        ts = now_ms()
        sess = await asyncio.to_thread(_resolve_read_session, req, settings, authority, ts)
        if sess is None:
            return _json_no_store(
                {
                    "allocated": False,
                    "generation": 1,
                    "chain_verified": True,
                    "broken_seq": None,
                    "preset_runs": [],
                    "vault_spans": [],
                    "audit_entries": [],
                    "custom_ring": {"active": False, "entry_count": 0, "entries": []},
                }
            )
        try:
            snap = await asyncio.to_thread(
                read_sandbox_audit, preset_store, sandbox_id=sess[0], ts_ms=ts, run_seq=run_seq
            )
        except AuditChainIntegrityError as chain_err:
            return _json_no_store({"error": chain_err.error_code}, status_code=503)
        snap["custom_ring"] = custom_ring.read_summary(sess[0], ts)
        return _json_no_store(snap)

    @app.post(f"{API_PREFIX}/presets/{{preset_id}}/run")
    async def run_preset(preset_id: str, req: Request) -> JSONResponse:
        ts = now_ms()
        auth_res = await asyncio.to_thread(_authorize_mutation, req, settings, authority, ts)
        if isinstance(auth_res, JSONResponse):
            return auth_res
        sandbox_id, expires_ms, set_cookie = auth_res
        doc = presets_by_id.get(preset_id)
        if doc is None:
            return _json_no_store({"error": "unknown_preset"}, status_code=404)

        raw_body = await _read_bounded_body(req, 4096)
        if raw_body is None:
            return _json_no_store({"error": "body_too_large"}, status_code=413)
        if raw_body.strip():
            try:
                parsed_body = json.loads(raw_body.decode("utf-8"))
                if not isinstance(parsed_body, dict):
                    return _json_no_store({"error": "invalid_json"}, status_code=400)
            except (UnicodeDecodeError, ValueError):
                return _json_no_store({"error": "invalid_json"}, status_code=400)

        raw_input = doc.raw_bytes
        masked = await asyncio.to_thread(mask_bytes, raw_input)
        try:
            await asyncio.to_thread(leak_gate, masked.masked_bytes, masked.vault)
        except LeakGateBlocked as leak_err:
            try:
                receipt = await asyncio.to_thread(
                    record_preset_leak_blocked,
                    preset_store,
                    sandbox_id=sandbox_id,
                    expires_ms=expires_ms,
                    ts_ms=ts,
                    preset_id=preset_id,
                    masked=masked,
                    leak_err=leak_err,
                )
            except AuditChainIntegrityError as chain_err:
                code = 503 if chain_err.error_code == "audit_master_key_invalid" else 409
                return _json_no_store(
                    {
                        "error": chain_err.error_code,
                        "broken_seq": chain_err.broken_seq,
                        "fix": "POST /reset to start a fresh sandbox generation",
                    },
                    status_code=code,
                )
            resp422 = _json_no_store(receipt, status_code=422)
            if set_cookie:
                resp422.headers["Set-Cookie"] = set_cookie
            return resp422

        expected_msha, draft_masked_str = bundle_info.responses_by_preset[preset_id]
        if expected_msha and expected_msha != masked.masked_sha256:
            return _json_no_store({"error": "bundle_masked_sha256_mismatch"}, status_code=422)
        outbound_bytes = draft_masked_str.encode("utf-8")
        try:
            restored_bytes, resolved_n = restore_outbound_with_count(outbound_bytes, masked.vault)
        except RestorationError as rest_err:
            return _json_no_store({"error": rest_err.error_code}, status_code=422)
        rt_ok = verify_input_roundtrip(raw_input, masked.masked_bytes, masked.vault)
        if not rt_ok:
            return _json_no_store({"error": "roundtrip_verification_failed"}, status_code=422)

        replay_kind = (
            "recorded_model_replayed" if bundle_info.recorded else "sample_bundle_replayed"
        )
        restored_sha = hashlib.sha256(restored_bytes).hexdigest()
        try:
            ledger_res = await asyncio.to_thread(
                record_preset_success,
                preset_store,
                sandbox_id=sandbox_id,
                expires_ms=expires_ms,
                ts_ms=ts,
                preset_id=preset_id,
                masked=masked,
                bundle_sha256=bundle_info.bundle_sha256,
                outbound_masked_sha256=hashlib.sha256(outbound_bytes).hexdigest(),
                restored_sha256=restored_sha,
                resolved_tokens=resolved_n,
                replay_event_kind=replay_kind,
            )
        except AuditChainIntegrityError as chain_err:
            code = 503 if chain_err.error_code == "audit_master_key_invalid" else 409
            return _json_no_store(
                {
                    "error": chain_err.error_code,
                    "broken_seq": chain_err.broken_seq,
                    "fix": "POST /reset to start a fresh sandbox generation",
                },
                status_code=code,
            )
        resp = _json_no_store(
            {
                "preset_id": preset_id,
                "generation": ledger_res["generation"],
                "run_seq": ledger_res["run_seq"],
                "raw_text": raw_input.decode("utf-8"),
                "masked_text": masked.masked_bytes.decode("utf-8"),
                "outbound_masked_note": draft_masked_str,
                "restored_note": restored_bytes.decode("utf-8"),
                "roundtrip_exact": True,
                "resolved_tokens": resolved_n,
                "class_counts": masked.class_counts,
                "bundle_sha256": bundle_info.bundle_sha256,
                "recorded": bundle_info.recorded,
                "bundle_label": bundle_info.label,
                "audit_entries": ledger_res["audit_entries"],
            }
        )
        if set_cookie:
            resp.headers["Set-Cookie"] = set_cookie
        return resp

    @app.post(f"{API_PREFIX}/audit/reveal")
    async def reveal_audit(req: Request) -> JSONResponse:
        ts = now_ms()
        auth_res = await asyncio.to_thread(_authorize_mutation, req, settings, authority, ts)
        if isinstance(auth_res, JSONResponse):
            return auth_res
        sandbox_id, _, set_cookie = auth_res
        raw_body = await _read_bounded_body(req, 1024)
        if raw_body is None:
            return _json_no_store({"error": "body_too_large"}, status_code=413)
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
        except (UnicodeDecodeError, ValueError):
            return _json_no_store({"error": "invalid_json"}, status_code=400)
        if not isinstance(body, dict) or body.get("role") != "supervisor":
            return _json_no_store({"error": "supervisor_role_required"}, status_code=403)
        r_seq = int(body["run_seq"]) if isinstance(body.get("run_seq"), int) else None
        try:
            revealed = await asyncio.to_thread(
                reveal_sandbox_vault, preset_store, sandbox_id=sandbox_id, ts_ms=ts, run_seq=r_seq
            )
        except AuditChainIntegrityError as chain_err:
            code = 503 if chain_err.error_code == "audit_master_key_invalid" else 409
            return _json_no_store(
                {
                    "error": chain_err.error_code,
                    "broken_seq": chain_err.broken_seq,
                    "fix": "POST /reset to start a fresh sandbox generation",
                },
                status_code=code,
            )
        if revealed is None:
            return _json_no_store({"error": "no_preset_run"}, status_code=404)
        resp = _json_no_store(revealed)
        if set_cookie:
            resp.headers["Set-Cookie"] = set_cookie
        return resp

    @app.post(f"{API_PREFIX}/custom/mask-preview")
    async def custom_mask_preview(req: Request) -> JSONResponse:
        # Enforce exact Origin AND <= 2,048-byte raw ceiling BEFORE parsing or session minting
        if req.headers.get("origin") != settings.origin:
            return _json_no_store({"error": "origin_not_allowed"}, status_code=403)
        raw_body = await _read_bounded_body(req, CUSTOM_BODY_CEILING_BYTES)
        if raw_body is None:
            return _json_no_store(
                {"error": "body_too_large", "ceiling_bytes": CUSTOM_BODY_CEILING_BYTES},
                status_code=413,
            )
        ctype = req.headers.get("content-type", "").lower()
        try:
            if "application/json" in ctype:
                parsed = json.loads(raw_body.decode("utf-8", errors="strict"))
                if not isinstance(parsed, dict) or not isinstance(parsed.get("text"), str):
                    return _json_no_store({"error": "invalid_json_schema"}, status_code=400)
                input_bytes = parsed["text"].encode("utf-8")
            else:
                raw_body.decode("utf-8", errors="strict")
                input_bytes = raw_body
        except (UnicodeDecodeError, ValueError):
            return _json_no_store({"error": "invalid_utf8_or_json"}, status_code=400)

        if len(input_bytes) > CUSTOM_BODY_CEILING_BYTES:
            return _json_no_store(
                {"error": "body_too_large", "ceiling_bytes": CUSTOM_BODY_CEILING_BYTES},
                status_code=413,
            )

        ts = now_ms()
        auth_res = await asyncio.to_thread(_authorize_mutation, req, settings, authority, ts)
        if isinstance(auth_res, JSONResponse):
            return auth_res
        sandbox_id, expires_ms, set_cookie = auth_res
        gen = await asyncio.to_thread(preset_store.current_generation, sandbox_id, ts)
        db_bytes_before = await asyncio.to_thread(preset_store.sandbox_db_bytes, sandbox_id)

        masked = await asyncio.to_thread(mask_bytes, input_bytes)
        try:
            verdict = await asyncio.to_thread(leak_gate, masked.masked_bytes, masked.vault)
        except LeakGateBlocked as leak_err:
            try:
                custom_ring.record_custom_event(
                    sandbox_id=sandbox_id,
                    generation=gen,
                    lease_expires_ms=expires_ms,
                    now_ms=ts,
                    status="blocked_fail_closed",
                    input_bytes=len(input_bytes),
                    class_counts=masked.class_counts,
                    vault_for_hmac=masked.vault,
                    roundtrip_verified=False,
                )
            except CustomRingCapacityError as cap_err:
                return _json_no_store({"error": cap_err.error_code}, status_code=429)
            resp422 = _json_no_store(
                {
                    "error": leak_err.error_code,
                    "triggered_gate": leak_err.triggered_gate,
                    "entity_class": leak_err.entity_class,
                    "residual_rule_id": leak_err.residual_rule_id,
                    "bytes_crossed_model_boundary": 0,
                },
                status_code=422,
            )
            if set_cookie:
                resp422.headers["Set-Cookie"] = set_cookie
            return resp422

        rules_masked = build_rules_summary(masked)
        try:
            restored_rules, resolved_n = restore_outbound_with_count(rules_masked, masked.vault)
        except RestorationError as rest_err:
            return _json_no_store({"error": rest_err.error_code}, status_code=422)
        rt_ok = verify_input_roundtrip(input_bytes, masked.masked_bytes, masked.vault)
        if not rt_ok:
            return _json_no_store({"error": "roundtrip_verification_failed"}, status_code=422)
        try:
            ring_entry = custom_ring.record_custom_event(
                sandbox_id=sandbox_id,
                generation=gen,
                lease_expires_ms=expires_ms,
                now_ms=ts,
                status="completed",
                input_bytes=len(input_bytes),
                class_counts=masked.class_counts,
                vault_for_hmac=masked.vault,
                roundtrip_verified=True,
            )
        except CustomRingCapacityError as cap_err:
            return _json_no_store({"error": cap_err.error_code}, status_code=429)

        db_bytes_after = await asyncio.to_thread(preset_store.sandbox_db_bytes, sandbox_id)
        path_b_sqlite_delta = max(0, db_bytes_after - db_bytes_before)
        resp = _json_no_store(
            {
                "not_a_model_run": True,
                "label": "Deterministic masking only · no model runs on visitor text",
                "temporary_label": "Visitor-supplied text · processed temporarily",
                "input_bytes": len(input_bytes),
                "ceiling_bytes": CUSTOM_BODY_CEILING_BYTES,
                "masked_text": masked.masked_bytes.decode("utf-8"),
                "rules_template_masked": rules_masked.decode("utf-8"),
                "restored_rules_output": restored_rules.decode("utf-8"),
                "roundtrip_exact": True,
                "resolved_tokens": resolved_n,
                "spans_masked": len(masked.spans),
                "class_counts": masked.class_counts,
                "leak_gate_verdict": {
                    "passed": verdict.passed,
                    "vault_canaries_checked": verdict.vault_canaries_checked,
                    "digit_substrings_checked": verdict.digit_substrings_checked,
                    "residual_rules_checked": verdict.residual_rules_checked,
                    "uncued_prose_guaranteed": False,
                },
                "hmac_ring_receipt": ring_entry,
                "sqlite_bytes_written": path_b_sqlite_delta,
                "sandbox_sqlite_size_delta_bytes": path_b_sqlite_delta,
                "sandbox_path_a_db_bytes": db_bytes_after,
            }
        )
        if set_cookie:
            resp.headers["Set-Cookie"] = set_cookie
        return resp

    @app.post(f"{API_PREFIX}/reset")
    async def reset_sandbox(req: Request) -> JSONResponse:
        ts = now_ms()
        auth_res = await asyncio.to_thread(_authorize_mutation, req, settings, authority, ts)
        if isinstance(auth_res, JSONResponse):
            return auth_res
        sandbox_id, _, set_cookie = auth_res
        next_gen = await asyncio.to_thread(
            reset_sandbox_db, preset_store, sandbox_id=sandbox_id, ts_ms=ts
        )
        custom_ring.purge_sandbox(sandbox_id)
        resp = _json_no_store({"status": "reset", "next_generation": next_gen})
        if set_cookie:
            resp.headers["Set-Cookie"] = set_cookie
        return resp

    if settings.web_dir is not None:
        web_dir = settings.web_dir

        @app.get("/", include_in_schema=False)
        async def root_redirect() -> RedirectResponse:
            return RedirectResponse(f"{ROUTE_PREFIX}/overview.html", status_code=302)

        @app.get(f"{ROUTE_PREFIX}", include_in_schema=False)
        @app.get(f"{ROUTE_PREFIX}/", include_in_schema=False)
        async def route_index(req: Request) -> Response:
            hit = resolve_safe_web_file(web_dir, "overview.html")
            if hit is None:
                return _json_no_store({"error": "not_found"}, status_code=404)
            if "gzip" in req.headers.get("accept-encoding", ""):
                return Response(
                    content=gzip.compress(hit[0], compresslevel=6),
                    media_type=hit[1],
                    headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
                )
            return Response(content=hit[0], media_type=hit[1], headers={"Vary": "Accept-Encoding"})

        @app.get(f"{ROUTE_PREFIX}/{{asset_path:path}}", include_in_schema=False)
        async def route_asset(asset_path: str, req: Request) -> Response:
            hit = resolve_safe_web_file(web_dir, asset_path)
            if hit is None:
                return _json_no_store({"error": "not_found"}, status_code=404)
            if not asset_path.endswith(".woff2") and "gzip" in req.headers.get(
                "accept-encoding", ""
            ):
                return Response(
                    content=gzip.compress(hit[0], compresslevel=6),
                    media_type=hit[1],
                    headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
                )
            return Response(content=hit[0], media_type=hit[1], headers={"Vary": "Accept-Encoding"})

    return app
