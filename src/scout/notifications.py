"""Opt-in, contentless watchlist change notifications.

Notifications intentionally carry only the tracked target name and a bare pointer to
open Scout for details. They never include the watchlist question, scope, findings,
evidence, reports, or any other investigation content.

Supported environment variables for :func:`build_notifier_from_env` (evaluated in
this priority order):

Telegram:
  - ``SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN``
  - ``SCOUT_NOTIFY_TELEGRAM_CHAT_ID``

SMTP email:
  - ``SCOUT_NOTIFY_SMTP_HOST``
  - ``SCOUT_NOTIFY_SMTP_FROM``
  - ``SCOUT_NOTIFY_SMTP_TO`` (comma-separated recipients allowed)
  - ``SCOUT_NOTIFY_SMTP_USER`` (optional)
  - ``SCOUT_NOTIFY_SMTP_PASSWORD`` (optional)
  - ``SCOUT_NOTIFY_SMTP_PORT`` (optional, defaults to 25). Port 465 uses
    implicit TLS (SMTP over SSL); every other port requires STARTTLS before
    credentials or message content are sent.

With no complete configuration a :class:`NullNotifier` is returned.
"""

from __future__ import annotations

import inspect
import json
import math
import os
import smtplib
import ssl
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from email.message import EmailMessage
from typing import Any, Protocol, runtime_checkable

NOTIFY_TIMEOUT_SECONDS = 10.0
EMAIL_SUBJECT = "Scout: a tracked target changed"

TelegramSender = Callable[..., Any]
SmtpFactory = Callable[..., Any]


@runtime_checkable
class Notifier(Protocol):
    """Minimal notifier protocol used by watchlist finalization."""

    def notify_change(self, target_name: str) -> bool:
        """Notify that a tracked target changed; return whether delivery succeeded."""


class NullNotifier:
    """No-op notifier used when no opt-in notification channel is configured."""

    def notify_change(self, target_name: str) -> bool:
        return False


def change_message(target_name: str) -> str:
    """Return the only text ever sent by notification channels."""

    cleaned = "".join(
        char if ord(char) >= 32 and ord(char) != 127 else " " for char in str(target_name)
    )
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > 200:
        cleaned = cleaned[:199].rstrip() + "…"
    if not cleaned:
        cleaned = "Tracked target"
    return f"{cleaned} changed — open Scout to review"


# Resolve through module globals so tests/embedders can patch either this module's
# ``urlopen`` or ``urllib.request.urlopen``.
_ORIGINAL_URLOPEN: Any = urllib.request.urlopen
urlopen: Any = _ORIGINAL_URLOPEN


def _resolve_urlopen() -> Any:
    if urlopen is not _ORIGINAL_URLOPEN:
        return urlopen
    return urllib.request.urlopen


def _default_telegram_sender(url: str, payload: dict[str, Any], timeout: float) -> bool:
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    response = _resolve_urlopen()(request, timeout=timeout)
    try:
        status = getattr(response, "status", None)
        if status is None:
            getcode = getattr(response, "getcode", None)
            if callable(getcode):
                status = getcode()
        code: int | None = None
        if isinstance(status, int):
            code = status
        elif isinstance(status, str) and status.strip().isdigit():
            code = int(status.strip())
        if code is not None and not 200 <= code < 300:
            return False
        read = getattr(response, "read", None)
        body = read() if callable(read) else b""
        if isinstance(body, bytearray):
            body = bytes(body)
        if isinstance(body, bytes):
            try:
                parsed: Any = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
        elif isinstance(body, str):
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = None
        else:
            parsed = None
        if isinstance(parsed, dict) and parsed.get("ok") is False:
            return False
        return True
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass


def _invoke_telegram_sender(
    sender: TelegramSender,
    url: str,
    payload: dict[str, Any],
    timeout: float,
) -> Any:
    try:
        signature = inspect.signature(sender)
    except (TypeError, ValueError):
        return sender(url, payload, timeout)
    parameters = list(signature.parameters.values())
    positional = [
        param
        for param in parameters
        if param.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(param.kind is inspect.Parameter.VAR_POSITIONAL for param in parameters)
    if has_varargs or len(positional) >= 3:
        return sender(url, payload, timeout)
    if len(positional) == 2:
        return sender(url, payload)
    if len(positional) == 1:
        return sender(payload)
    return sender()


class TelegramNotifier:
    """Send contentless Telegram messages via the Bot API."""

    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        sender: TelegramSender | None = None,
        *,
        timeout: float = NOTIFY_TIMEOUT_SECONDS,
    ) -> None:
        self._bot_token = str(bot_token).strip()
        self._chat_id = str(chat_id).strip()
        self._sender = sender
        self._timeout = (
            timeout if math.isfinite(timeout) and timeout > 0 else NOTIFY_TIMEOUT_SECONDS
        )

    def __repr__(self) -> str:
        return (
            f"TelegramNotifier(bot_token='<redacted>', chat_id={self._chat_id!r}, "
            f"timeout={self._timeout!r})"
        )

    def notify_change(self, target_name: str) -> bool:
        if not self._bot_token or not self._chat_id:
            return False
        payload: dict[str, Any] = {
            "chat_id": self._chat_id,
            "text": change_message(target_name),
        }
        url = f"https://api.telegram.org/bot{self._bot_token}/sendMessage"
        sender = self._sender if self._sender is not None else _default_telegram_sender
        try:
            result = _invoke_telegram_sender(sender, url, payload, self._timeout)
        except Exception:
            return False
        if result is None:
            return True
        return bool(result)


def _normalize_recipients(to: str | Sequence[str]) -> list[str]:
    raw_items = to.split(",") if isinstance(to, str) else list(to)
    recipients: list[str] = []
    for item in raw_items:
        cleaned = str(item).strip()
        if cleaned and cleaned not in recipients:
            recipients.append(cleaned)
    return recipients


def _invoke_smtp_factory(factory: SmtpFactory, host: str, port: int, timeout: float) -> Any:
    try:
        signature = inspect.signature(factory)
    except (TypeError, ValueError):
        return factory(host, port, timeout=timeout)
    parameters = list(signature.parameters.values())
    positional = [
        param
        for param in parameters
        if param.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(param.kind is inspect.Parameter.VAR_POSITIONAL for param in parameters)
    has_varkw = any(param.kind is inspect.Parameter.VAR_KEYWORD for param in parameters)
    supports_timeout_keyword = has_varkw or any(
        param.name == "timeout"
        and param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        for param in parameters
    )
    if supports_timeout_keyword:
        return factory(host, port, timeout=timeout)
    if has_varargs or len(positional) >= 3:
        return factory(host, port, timeout)
    return factory(host, port)


def _send_email_message(
    send_message: Callable[..., Any],
    message: EmailMessage,
    from_addr: str,
    to_addrs: list[str],
) -> Any:
    try:
        signature = inspect.signature(send_message)
    except (TypeError, ValueError):
        return send_message(message, from_addr=from_addr, to_addrs=to_addrs)
    parameters = list(signature.parameters.values())
    has_varkw = any(param.kind is inspect.Parameter.VAR_KEYWORD for param in parameters)
    names = {param.name for param in parameters}
    if has_varkw or {"from_addr", "to_addrs"}.issubset(names):
        return send_message(message, from_addr=from_addr, to_addrs=to_addrs)
    return send_message(message)


class EmailNotifier:
    """Send contentless email notifications via stdlib SMTP."""

    def __init__(
        self,
        host: str,
        user: str,
        password: str,
        sender: str,
        to: str | Sequence[str],
        smtp_factory: SmtpFactory | None = None,
        port: int = 25,
        *,
        timeout: float = NOTIFY_TIMEOUT_SECONDS,
    ) -> None:
        self._host = str(host).strip()
        self._user = str(user).strip()
        self._password = str(password)
        self._sender = str(sender).strip()
        self._recipients = _normalize_recipients(to)
        self._smtp_factory = smtp_factory
        self._port = port
        self._timeout = (
            timeout if math.isfinite(timeout) and timeout > 0 else NOTIFY_TIMEOUT_SECONDS
        )

    def __repr__(self) -> str:
        return (
            f"EmailNotifier(host={self._host!r}, port={self._port!r}, user='<redacted>', "
            f"password='<redacted>', sender={self._sender!r}, to={self._recipients!r})"
        )

    @staticmethod
    def _close_server(server: Any) -> None:
        close_fn = getattr(server, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass
            return
        quit_fn = getattr(server, "quit", None)
        if callable(quit_fn):
            try:
                quit_fn()
            except Exception:
                pass

    def _open_server(self) -> Any:
        implicit_tls = self._port == 465
        factory = self._smtp_factory
        if factory is None:
            factory = smtplib.SMTP_SSL if implicit_tls else smtplib.SMTP
        server = _invoke_smtp_factory(factory, self._host, self._port, self._timeout)
        if implicit_tls:
            return server
        try:
            ehlo = getattr(server, "ehlo", None)
            starttls = getattr(server, "starttls", None)
            if not callable(ehlo) or not callable(starttls):
                raise RuntimeError("SMTP server does not support STARTTLS")
            ehlo()
            starttls(context=ssl.create_default_context())
            ehlo()
        except Exception:
            self._close_server(server)
            raise
        return server

    def notify_change(self, target_name: str) -> bool:
        if not self._host or not self._sender or not self._recipients:
            return False
        message = EmailMessage()
        message["Subject"] = EMAIL_SUBJECT
        message["From"] = self._sender
        message["To"] = ", ".join(self._recipients)
        message.set_content(change_message(target_name))
        try:
            server = self._open_server()
        except Exception:
            return False
        try:
            if self._user and self._password:
                login = getattr(server, "login", None)
                if callable(login):
                    login(self._user, self._password)
            send_message = getattr(server, "send_message", None)
            if not callable(send_message):
                return False
            _send_email_message(send_message, message, self._sender, self._recipients)
        except Exception:
            return False
        finally:
            quit_fn = getattr(server, "quit", None)
            if callable(quit_fn):
                try:
                    quit_fn()
                except Exception:
                    close_fn = getattr(server, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            pass
            else:
                close_fn = getattr(server, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass
        return True


def build_notifier_from_env(environ: Mapping[str, str] | None = None) -> Notifier:
    """Build a notifier from opt-in ``SCOUT_NOTIFY_*`` environment variables.

    Telegram wins when both ``SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN`` and
    ``SCOUT_NOTIFY_TELEGRAM_CHAT_ID`` are set. Otherwise SMTP is configured from
    ``SCOUT_NOTIFY_SMTP_HOST``, ``SCOUT_NOTIFY_SMTP_FROM``, and
    ``SCOUT_NOTIFY_SMTP_TO`` plus optional ``SCOUT_NOTIFY_SMTP_USER``,
    ``SCOUT_NOTIFY_SMTP_PASSWORD``, and ``SCOUT_NOTIFY_SMTP_PORT``. Incomplete
    configuration yields :class:`NullNotifier`.
    """

    env = os.environ if environ is None else environ

    def get(name: str) -> str:
        value = env.get(name)
        return value.strip() if isinstance(value, str) else ""

    telegram_token = get("SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN")
    telegram_chat_id = get("SCOUT_NOTIFY_TELEGRAM_CHAT_ID")
    if telegram_token and telegram_chat_id:
        return TelegramNotifier(telegram_token, telegram_chat_id)

    smtp_host = get("SCOUT_NOTIFY_SMTP_HOST")
    smtp_from = get("SCOUT_NOTIFY_SMTP_FROM")
    smtp_to = get("SCOUT_NOTIFY_SMTP_TO")
    if smtp_host and smtp_from and smtp_to:
        port = 25
        raw_port = get("SCOUT_NOTIFY_SMTP_PORT")
        if raw_port:
            try:
                parsed_port = int(raw_port)
            except ValueError:
                parsed_port = 0
            if 1 <= parsed_port <= 65535:
                port = parsed_port
        password = env.get("SCOUT_NOTIFY_SMTP_PASSWORD", "")
        return EmailNotifier(
            host=smtp_host,
            user=get("SCOUT_NOTIFY_SMTP_USER"),
            password=password if isinstance(password, str) else "",
            sender=smtp_from,
            to=smtp_to,
            port=port,
        )
    return NullNotifier()


__all__ = [
    "EMAIL_SUBJECT",
    "NOTIFY_TIMEOUT_SECONDS",
    "EmailNotifier",
    "Notifier",
    "NullNotifier",
    "TelegramNotifier",
    "build_notifier_from_env",
    "change_message",
]
