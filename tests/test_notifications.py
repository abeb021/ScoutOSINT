from __future__ import annotations

import json
import smtplib
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from scout.domain.research_map import FindingNode
from scout.notifications import (
    EMAIL_SUBJECT,
    EmailNotifier,
    NullNotifier,
    TelegramNotifier,
    build_notifier_from_env,
    change_message,
)
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService


@pytest.fixture(autouse=True)
def _clear_notify_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "SCOUT_WATCHLIST_INTERVAL_SECONDS",
        "SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN",
        "SCOUT_NOTIFY_TELEGRAM_CHAT_ID",
        "SCOUT_NOTIFY_SMTP_HOST",
        "SCOUT_NOTIFY_SMTP_FROM",
        "SCOUT_NOTIFY_SMTP_TO",
        "SCOUT_NOTIFY_SMTP_USER",
        "SCOUT_NOTIFY_SMTP_PASSWORD",
        "SCOUT_NOTIFY_SMTP_PORT",
    ):
        monkeypatch.delenv(name, raising=False)


class _FakeNotifier:
    def __init__(self, *, fail_with: str | None = None) -> None:
        self.calls: list[str] = []
        self._fail_with = fail_with

    def notify_change(self, target_name: str) -> bool:
        self.calls.append(target_name)
        if self._fail_with is not None:
            raise RuntimeError(self._fail_with)
        return True


class _FakeTelegramResponse:
    def __init__(self, *, status: int = 200, body: bytes = b'{"ok":true}') -> None:
        self.status = status
        self._body = body
        self.closed = False

    def read(self) -> bytes:
        return self._body

    def close(self) -> None:
        self.closed = True


class _FakeSmtpServer:
    def __init__(self, *, fail_starttls: bool = False) -> None:
        self.logins: list[tuple[str, str]] = []
        self.sent: list[tuple[Any, str, list[str]]] = []
        self.events: list[str] = []
        self.starttls_contexts: list[Any] = []
        self.quit_called = False
        self.closed = False
        self._fail_starttls = fail_starttls

    def ehlo(self) -> tuple[int, bytes]:
        self.events.append("ehlo")
        return (250, b"fake")

    def starttls(self, *, context: Any = None) -> tuple[int, bytes]:
        self.events.append("starttls")
        self.starttls_contexts.append(context)
        if self._fail_starttls:
            raise OSError("TLS handshake failed")
        return (220, b"ready")

    def login(self, user: str, password: str) -> None:
        self.events.append("login")
        self.logins.append((user, password))

    def send_message(
        self,
        message: Any,
        from_addr: str,
        to_addrs: list[str],
    ) -> None:
        self.events.append("send")
        self.sent.append((message, from_addr, to_addrs))

    def close(self) -> None:
        self.closed = True

    def quit(self) -> None:
        self.events.append("quit")
        self.quit_called = True


@contextmanager
def _make_service(
    tmp_path: Path,
    notifier: Any,
    *,
    provider: Any = None,
) -> Iterator[ScoutService]:
    service = ScoutService(
        data_dir=tmp_path / f"notify-data-{uuid4().hex}",
        provider=provider if provider is not None else DemoProvider(),
        token="test-token",
        notifier=notifier,
    )
    try:
        yield service
    finally:
        service.close()


def test_change_message_is_contentless() -> None:
    assert change_message("@demo") == "@demo changed — open Scout to review"
    message = change_message("Demo\nTarget")
    assert message == "Demo Target changed — open Scout to review"
    assert "changed — open Scout to review" in message
    assert "?" not in message
    for forbidden in ("Which profiles", "finding", "report", "scope", "evi_"):
        assert forbidden not in message


def test_null_notifier_returns_false() -> None:
    notifier = NullNotifier()
    assert notifier.notify_change("@demo") is False


def test_telegram_notifier_posts_only_chat_id_and_text() -> None:
    captured: list[tuple[str, dict[str, Any], float]] = []

    def sender(url: str, payload: dict[str, Any], timeout: float) -> bool:
        captured.append((url, payload, timeout))
        return True

    token = "123456:SUPER_SECRET_TOKEN"
    notifier = TelegramNotifier(token, "chat-42", sender=sender)
    assert notifier.notify_change("@demo") is True
    assert len(captured) == 1
    url, payload, timeout = captured[0]
    assert url == f"https://api.telegram.org/bot{token}/sendMessage"
    assert payload == {
        "chat_id": "chat-42",
        "text": "@demo changed — open Scout to review",
    }
    assert set(payload) == {"chat_id", "text"}
    assert 0 < timeout <= 30
    assert token not in repr(notifier)
    assert "SUPER_SECRET_TOKEN" not in str(notifier)

    failing = TelegramNotifier(token, "chat-42", sender=lambda url, payload: False)
    assert failing.notify_change("@demo") is False

    def broken(url: str, payload: dict[str, Any], timeout: float) -> bool:
        raise RuntimeError(f"network failed for {token}")

    erroring = TelegramNotifier(token, "chat-42", sender=broken)
    assert erroring.notify_change("@demo") is False


def test_telegram_notifier_default_urllib_sender(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests: list[urllib.request.Request] = []
    timeouts: list[float] = []

    def fake_urlopen(request: urllib.request.Request, *, timeout: float) -> _FakeTelegramResponse:
        requests.append(request)
        timeouts.append(timeout)
        return _FakeTelegramResponse()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    notifier = TelegramNotifier("token-abc", "chat-1")
    assert notifier.notify_change("@demo") is True
    assert len(requests) == 1
    request = requests[0]
    assert request.full_url == "https://api.telegram.org/bottoken-abc/sendMessage"
    assert request.get_method() == "POST"
    raw_data = request.data
    assert isinstance(raw_data, bytes)
    body = json.loads(raw_data.decode("utf-8"))
    assert body == {"chat_id": "chat-1", "text": "@demo changed — open Scout to review"}
    assert 0 < timeouts[0] <= 30

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda request, *, timeout: _FakeTelegramResponse(status=500),
    )
    assert notifier.notify_change("@demo") is False

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda request, *, timeout: _FakeTelegramResponse(body=b'{"ok":false}'),
    )
    assert notifier.notify_change("@demo") is False

    def blow_up(request: urllib.request.Request, *, timeout: float) -> Any:
        raise OSError("connection refused token-abc")

    monkeypatch.setattr(urllib.request, "urlopen", blow_up)
    assert notifier.notify_change("@demo") is False


def test_email_notifier_uses_stdlib_message_and_swallows_errors() -> None:
    servers: list[_FakeSmtpServer] = []
    calls: list[tuple[str, int, float]] = []

    def smtp_factory(host: str, port: int, timeout: float = 10.0) -> _FakeSmtpServer:
        calls.append((host, port, timeout))
        server = _FakeSmtpServer()
        servers.append(server)
        return server

    notifier = EmailNotifier(
        host="smtp.example.invalid",
        user="mailer",
        password="smtp-secret-password",
        sender="scout@example.invalid",
        to="analyst@example.invalid, second@example.invalid",
        smtp_factory=smtp_factory,
        port=587,
    )
    assert "smtp-secret-password" not in repr(notifier)
    assert "mailer" not in repr(notifier)
    assert notifier.notify_change("@demo") is True
    assert len(calls) == 1
    host, port, timeout = calls[0]
    assert (host, port) == ("smtp.example.invalid", 587)
    assert 0 < timeout <= 30
    server = servers[0]
    assert server.logins == [("mailer", "smtp-secret-password")]
    assert server.quit_called is True
    assert server.events[:4] == ["ehlo", "starttls", "ehlo", "login"]
    assert server.events.index("starttls") < server.events.index("login")
    assert server.events.index("starttls") < server.events.index("send")
    assert len(server.starttls_contexts) == 1
    assert server.starttls_contexts[0] is not None
    assert len(server.sent) == 1
    message, from_addr, to_addrs = server.sent[0]
    assert from_addr == "scout@example.invalid"
    assert to_addrs == ["analyst@example.invalid", "second@example.invalid"]
    assert message["Subject"] == EMAIL_SUBJECT == "Scout: a tracked target changed"
    assert message["From"] == "scout@example.invalid"
    assert message["To"] == "analyst@example.invalid, second@example.invalid"
    body = message.get_content().strip()
    assert body == "@demo changed — open Scout to review"

    def broken_factory(host: str, port: int, timeout: float = 10.0) -> Any:
        raise OSError("smtp down")

    failing = EmailNotifier(
        "smtp.example.invalid",
        "user",
        "password",
        "scout@example.invalid",
        "analyst@example.invalid",
        smtp_factory=broken_factory,
    )
    assert failing.notify_change("@demo") is False


def test_email_notifier_port_465_uses_implicit_tls_without_starttls() -> None:
    servers: list[_FakeSmtpServer] = []

    def smtp_factory(host: str, port: int, timeout: float = 10.0) -> _FakeSmtpServer:
        server = _FakeSmtpServer()
        servers.append(server)
        return server

    notifier = EmailNotifier(
        host="smtp.example.invalid",
        user="mailer",
        password="smtp-secret-password",
        sender="scout@example.invalid",
        to="analyst@example.invalid",
        smtp_factory=smtp_factory,
        port=465,
    )
    assert notifier.notify_change("@demo") is True
    server = servers[0]
    assert "starttls" not in server.events
    assert "ehlo" not in server.events
    assert server.events == ["login", "send", "quit"]
    assert server.logins == [("mailer", "smtp-secret-password")]
    assert len(server.sent) == 1


def test_email_notifier_default_factory_uses_smtp_ssl_only_for_465(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str, int, Any]] = []

    class FakeServer(_FakeSmtpServer):
        pass

    def make_factory(kind: str) -> Any:
        def factory(host: str, port: int, timeout: float = 10.0) -> FakeServer:
            calls.append((kind, host, port, timeout))
            return FakeServer()

        return factory

    monkeypatch.setattr(smtplib, "SMTP", make_factory("smtp"))
    monkeypatch.setattr(smtplib, "SMTP_SSL", make_factory("ssl"))
    ssl_notifier = EmailNotifier(
        host="smtp.example.invalid",
        user="",
        password="",
        sender="scout@example.invalid",
        to="analyst@example.invalid",
        port=465,
    )
    assert ssl_notifier.notify_change("@demo") is True
    starttls_notifier = EmailNotifier(
        host="smtp.example.invalid",
        user="",
        password="",
        sender="scout@example.invalid",
        to="analyst@example.invalid",
        port=587,
    )
    assert starttls_notifier.notify_change("@demo") is True
    assert [(kind, port) for kind, _host, port, _timeout in calls] == [
        ("ssl", 465),
        ("smtp", 587),
    ]


def test_email_notifier_starttls_failure_does_not_send_credentials_or_content() -> None:
    servers: list[_FakeSmtpServer] = []

    def smtp_factory(host: str, port: int, timeout: float = 10.0) -> _FakeSmtpServer:
        server = _FakeSmtpServer(fail_starttls=True)
        servers.append(server)
        return server

    notifier = EmailNotifier(
        host="smtp.example.invalid",
        user="mailer",
        password="smtp-secret-password",
        sender="scout@example.invalid",
        to="analyst@example.invalid",
        smtp_factory=smtp_factory,
        port=587,
    )
    assert notifier.notify_change("@demo") is False
    server = servers[0]
    assert server.events == ["ehlo", "starttls"]
    assert server.logins == []
    assert server.sent == []
    assert server.closed is True


def test_build_notifier_from_env_priority_and_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert isinstance(build_notifier_from_env(), NullNotifier)

    monkeypatch.setenv("SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN", "tg-secret-token")
    monkeypatch.setenv("SCOUT_NOTIFY_TELEGRAM_CHAT_ID", "chat-99")
    telegram = build_notifier_from_env()
    assert isinstance(telegram, TelegramNotifier)
    assert "tg-secret-token" not in repr(telegram)

    monkeypatch.setenv("SCOUT_NOTIFY_SMTP_HOST", "smtp.example.invalid")
    monkeypatch.setenv("SCOUT_NOTIFY_SMTP_FROM", "scout@example.invalid")
    monkeypatch.setenv("SCOUT_NOTIFY_SMTP_TO", "analyst@example.invalid")
    # Telegram takes priority when complete.
    assert isinstance(build_notifier_from_env(), TelegramNotifier)

    monkeypatch.delenv("SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN")
    monkeypatch.delenv("SCOUT_NOTIFY_TELEGRAM_CHAT_ID")
    monkeypatch.setenv("SCOUT_NOTIFY_SMTP_USER", "mailer")
    monkeypatch.setenv("SCOUT_NOTIFY_SMTP_PASSWORD", "smtp-secret")
    monkeypatch.setenv("SCOUT_NOTIFY_SMTP_PORT", "2525")
    email = build_notifier_from_env()
    assert isinstance(email, EmailNotifier)
    assert "smtp-secret" not in repr(email)
    assert "465" not in repr(email)
    assert email._port == 2525

    monkeypatch.setenv("SCOUT_NOTIFY_SMTP_PORT", "not-a-port")
    fallback_port = build_notifier_from_env()
    assert isinstance(fallback_port, EmailNotifier)
    assert fallback_port._port == 25

    partial = build_notifier_from_env({"SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN": "only-token"})
    assert isinstance(partial, NullNotifier)


def test_service_watchlist_notifications_baseline_change_and_failure(
    tmp_path: Path,
) -> None:
    notifier = _FakeNotifier()
    with _make_service(tmp_path, notifier) as service:
        watchlist = service.create_watchlist(
            name="Notify monitor",
            selector="@demo",
            question="Which profiles belong to @demo?",
            interval_seconds=600,
        )
        baseline = service.run_watchlist(watchlist.id, background=False)
        assert baseline["watchlist_run"]["baseline"] is True
        assert notifier.calls == []

        no_change = service.run_watchlist(watchlist.id, background=False)
        assert no_change["change"] is None
        assert notifier.calls == []

        case_id = baseline["watchlist"]["last_case_id"]
        assert case_id is not None
        research_map = service.get_map(case_id)
        finding = next(node for node in research_map.nodes if isinstance(node, FindingNode))
        service.decide_finding(
            case_id,
            finding.id,
            decision="confirm",
            note="confirmed for notification test",
            operator="analyst",
        )
        changed = service.run_watchlist(watchlist.id, background=False)
        assert changed["watchlist_run"]["changed"] is True
        assert changed["change"]["changed"] is True
        assert notifier.calls == ["@demo"]

        service.provider = ScriptedProvider([])
        failed = service.run_watchlist(watchlist.id, background=False)
        assert failed["watchlist_run"]["status"] == "failed"
        assert notifier.calls == ["@demo"]

        log_path = service.data_dir / "logs" / "scout.jsonl"
        log_text = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
        assert finding.claim not in log_text
        assert "confirmed for notification test" not in log_text


def test_service_notification_failure_is_swallowed_without_secret_log(
    tmp_path: Path,
) -> None:
    secret = "notify-secret-token-should-not-log"
    notifier = _FakeNotifier(fail_with=secret)
    with _make_service(tmp_path, notifier) as service:
        watchlist = service.create_watchlist(
            name="Failing notifier monitor",
            selector="@demo",
            question="Which profiles belong to @demo?",
            interval_seconds=600,
        )
        baseline = service.run_watchlist(watchlist.id, background=False)
        case_id = baseline["watchlist"]["last_case_id"]
        assert case_id is not None
        research_map = service.get_map(case_id)
        finding = next(node for node in research_map.nodes if isinstance(node, FindingNode))
        service.decide_finding(
            case_id,
            finding.id,
            decision="confirm",
            note="confirm",
            operator="analyst",
        )
        changed = service.run_watchlist(watchlist.id, background=False)
        assert changed["watchlist_run"]["status"] == "completed"
        assert changed["watchlist_run"]["changed"] is True
        assert changed["change"]["changed"] is True
        assert notifier.calls == ["@demo"]
        log_path = service.data_dir / "logs" / "scout.jsonl"
        log_text = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
        assert secret not in log_text
        assert "watchlist_notification_failed" in log_text
