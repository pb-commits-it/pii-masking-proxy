"""AF_UNIX / socket-activation + standalone loopback walkthrough server for pii-masking-proxy."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import logging
import os
import resource
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path

import uvicorn
from fastapi import FastAPI

from pii_proxy.app import ProxySettings, create_app
from pii_proxy.storage import (
    CustomHmacRing,
    PresetStore,
    build_session_authority,
    now_ms,
    sweep_expired_dbs,
)

SD_LISTEN_FDS_START = 3


def disable_core_dumps() -> None:
    """Enforce LimitCORE=0 in process so visitor custom RAM buffers never spill on crash."""
    with suppress(OSError, ValueError):
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def sd_notify(message: str) -> bool:
    target = os.environ.get("NOTIFY_SOCKET")
    if not target:
        return False
    address = "\0" + target[1:] if target.startswith("@") else target
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.connect(address)
        sock.sendall(message.encode("utf-8"))
    return True


def is_loopback_host(host: str) -> bool:
    clean = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return clean == "localhost"


def activated_unix_socket() -> int:
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("--socket-activation needs exactly one systemd socket")
    sock = socket.socket(fileno=SD_LISTEN_FDS_START)
    if sock.family != socket.AF_UNIX:
        raise SystemExit("Activated socket must be AF_UNIX")
    sock.detach()
    for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(key, None)
    return SD_LISTEN_FDS_START


def bound_unix_socket(path: Path) -> int:
    if path.is_symlink() or path.exists():
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o117)
    try:
        sock.bind(str(path))
    except BaseException:
        sock.close()
        raise
    finally:
        os.umask(old_umask)
    os.chmod(path, 0o660)
    return sock.detach()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run pii-masking-proxy server.")
    p.add_argument("--state-dir", type=Path, required=True)
    p.add_argument("--origin", required=True)
    where = p.add_mutually_exclusive_group(required=True)
    where.add_argument("--socket-activation", action="store_true")
    where.add_argument("--uds", type=Path)
    where.add_argument("--listen", help="Loopback HOST:PORT only (e.g. 127.0.0.1:8706)")
    p.add_argument("--standalone-session", action="store_true")
    p.add_argument("--self-tick", type=int, default=60)
    p.add_argument("--web-dir", type=Path)
    p.add_argument("--bundles-dir", type=Path, default=Path("bundles"))
    return p.parse_args(argv)


def build_server_app(ns: argparse.Namespace) -> tuple[FastAPI, uvicorn.Config]:
    disable_core_dumps()
    host = ""
    port = 0
    if ns.listen:
        raw_host, _, port_s = ns.listen.rpartition(":")
        if not is_loopback_host(raw_host) or not port_s.isdigit():
            raise SystemExit("Refusing to listen on non-loopback address")
        host = raw_host[1:-1] if raw_host.startswith("[") and raw_host.endswith("]") else raw_host
        port = int(port_s)

    behind_nginx = bool(ns.uds is not None or ns.socket_activation)
    preset_store = PresetStore(ns.state_dir / "v1")
    custom_ring = CustomHmacRing()
    authority = None
    if ns.standalone_session:
        secure_cookie = ns.origin.startswith("https://")
        authority = build_session_authority(
            ns.state_dir, origin=ns.origin, secure_cookie=secure_cookie
        )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        tasks: list[asyncio.Task[None]] = []
        if ns.self_tick > 0:

            async def ticker() -> None:
                while True:
                    await asyncio.sleep(ns.self_tick)
                    try:
                        ts = now_ms()
                        await asyncio.to_thread(sweep_expired_dbs, preset_store, ts_ms=ts)
                        custom_ring.sweep(ts)
                        if authority is not None:
                            await asyncio.to_thread(authority.sweep, ts)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        logging.getLogger("pii_proxy.serve").warning(
                            "background sweep error: %s", type(exc).__name__
                        )
                        continue

            tasks.append(asyncio.create_task(ticker()))
        sd_notify("READY=1")
        try:
            yield
        finally:
            sd_notify("STOPPING=1")
            for task in tasks:
                task.cancel()
            for task in tasks:
                with suppress(asyncio.CancelledError):
                    await task
            if authority is not None:
                authority.close()

    settings = ProxySettings(
        origin=ns.origin,
        trust_forwarded_headers=behind_nginx and not ns.standalone_session,
        web_dir=ns.web_dir,
        bundles_dir=ns.bundles_dir if ns.bundles_dir and ns.bundles_dir.exists() else None,
    )
    app = create_app(
        settings,
        preset_store=preset_store,
        custom_ring=custom_ring,
        authority=authority,
        lifespan=lifespan,
    )
    common: dict[str, object] = {
        "access_log": False,
        "log_level": "warning",
        "server_header": False,
        "date_header": False,
    }
    if ns.socket_activation:
        cfg = uvicorn.Config(app, fd=activated_unix_socket(), **common)  # type: ignore[arg-type]
    elif ns.uds is not None:
        cfg = uvicorn.Config(app, fd=bound_unix_socket(ns.uds), **common)  # type: ignore[arg-type]
    else:
        cfg = uvicorn.Config(app, host=host, port=port, **common)  # type: ignore[arg-type]
    return app, cfg


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    _, cfg = build_server_app(ns)
    uvicorn.Server(cfg).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
