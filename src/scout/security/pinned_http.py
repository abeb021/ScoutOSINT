"""DNS-pinned HTTP transport that validates addresses at connect time.

Validation-before-request has a DNS rebinding window: the resolver used to
approve a hostname may return a different address when the HTTP client later
resolves the same name. This transport wires an ``httpcore`` network backend
that resolves and validates the target immediately before opening the TCP
connection, so the validated public IP is the IP actually connected to.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable

import httpcore
import httpx
from httpcore._backends.base import SOCKET_OPTION, NetworkStream
from httpcore._backends.sync import SyncBackend
from httpcore._exceptions import ConnectError, ConnectTimeout

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
AddressValidator = Callable[[str, int], list[IPAddress]]


class PinnedNetworkBackend(SyncBackend):
    """Connect only to addresses returned by a validating resolver callback."""

    def __init__(self, validate: AddressValidator) -> None:
        self._validate = validate

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> NetworkStream:
        try:
            addresses = self._validate(host, port)
        except Exception as exc:
            raise ConnectError(f"blocked or invalid target host {host}: {exc}") from exc
        if not addresses:
            raise ConnectError(f"target host {host} resolved to no usable address")
        last_error: Exception | None = None
        for address in addresses:
            candidate: IPAddress = address
            if isinstance(candidate, ipaddress.IPv6Address) and candidate.ipv4_mapped is not None:
                candidate = candidate.ipv4_mapped
            try:
                return super().connect_tcp(
                    str(candidate),
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (ConnectError, ConnectTimeout) as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        raise ConnectError(f"could not connect to validated addresses for {host}")


class PinnedHTTPTransport(httpx.HTTPTransport):
    """httpx transport whose pool uses PinnedNetworkBackend and ignores proxy env."""

    def __init__(self, validate: AddressValidator) -> None:
        super().__init__(trust_env=False)
        old_pool = self._pool
        try:
            old_pool.close()
        except Exception:
            pass
        ssl_context = httpx.create_ssl_context(verify=True, cert=None, trust_env=False)
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            network_backend=PinnedNetworkBackend(validate),
        )


__all__ = ["AddressValidator", "PinnedHTTPTransport", "PinnedNetworkBackend"]
