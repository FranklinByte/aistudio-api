"""Offline regression tests for the distinction between HTTP and session status."""

import logging
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from aistudio_api.api.routes_accounts import rotate_account_cookies
from aistudio_api.application import background_tasks
from aistudio_api.application.account_rotator import AccountRotator
from aistudio_api.infrastructure.account import account_prober
from aistudio_api.infrastructure.account.account_models import AccountMeta


@pytest.mark.parametrize(
    ("body", "content_type", "kind"),
    [
        (b"", "text/plain", "empty"),
        (b'{"error":"PRIVATE"}', "application/json", "json_error"),
        (b'["PRIVATE"]', "application/json", "json"),
        (b"<div>PRIVATE</div>", "text/html; charset=utf-8", "html"),
        (b"PRIVATE", "text/plain", "other"),
        (b"x" * 65537, "application/json", "large"),
    ],
)
async def test_http_200_without_changes(body, content_type, kind, caplog):
    def respond(_request):
        return httpx.Response(200, headers={"content-type": content_type}, content=body)

    caplog.set_level(logging.INFO, logger=account_prober.logger.name)
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        result = await account_prober.rotate_google_cookies(
            {"__Secure-1PSIDTS": "PRIVATE"}, client=client
        )
    assert result == {"ok": True, "status": 200, "updated": []}
    assert (
        f"PG_DIAG rotate http=200 set_headers=0 changed=0 ts_changed=0 rolling_changed=0 body_kind={kind}"
        in caplog.messages
    )
    assert "PRIVATE" not in caplog.text


@pytest.mark.parametrize(("value", "changed"), [("PRIVATE", 0), ("PRIVATE_NEW", 1)])
async def test_returned_header_is_not_always_a_change(value, changed, caplog):
    def respond(_request):
        return httpx.Response(200, headers={"set-cookie": f"SIDCC={value}; Path=/"})

    caplog.set_level(logging.INFO, logger=account_prober.logger.name)
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        await account_prober.rotate_google_cookies(
            {"__Secure-1PSIDTS": "PRIVATE", "SIDCC": "PRIVATE"}, client=client
        )
    assert (
        f"PG_DIAG rotate http=200 set_headers=1 changed={changed} ts_changed=0 rolling_changed={changed} body_kind=empty"
        in caplog.messages
    )
    assert "PRIVATE" not in caplog.text


@pytest.mark.parametrize(
    ("reason", "label"),
    [
        ("ok", "ok"),
        ("signed_out", "signed_out"),
        ("redirect", "inconclusive"),
        ("probe_error:PRIVATE", "inconclusive"),
    ],
)
def test_probe_logs_only_known_labels(reason, label, caplog):
    caplog.set_level(logging.INFO, logger=background_tasks.logger.name)
    background_tasks._log_session_probe("http200_unchanged", reason)
    alive = {"ok": "1", "signed_out": "0"}.get(label, "unknown")
    assert (
        f"PG_DIAG probe trigger=http200_unchanged alive={alive} result={label}"
        in caplog.messages
    )
    assert "PRIVATE" not in caplog.text


@pytest.mark.parametrize(
    ("result", "outcome"),
    [
        ({"ok": True, "status": 200, "updated": []}, "unchanged"),
        ({"ok": True, "status": 200, "updated": ["test"]}, "changed"),
        ({"ok": True, "status": 200, "skipped": "recent_rotation_reused"}, "skipped"),
        ({"ok": False, "status": 200, "stale": True}, "stale"),
        ({"ok": False, "status": 429, "error": "PRIVATE"}, "failed"),
    ],
)
async def test_manual_rotation_does_not_clear_expiry_or_quota(result, outcome):
    service, runtime = MagicMock(), MagicMock()
    service.rotate_account_cookies = AsyncMock(return_value=result)
    response = await rotate_account_cookies("test", service, runtime)
    assert response["outcome"] == outcome
    assert response["ok"] == result["ok"]
    assert "PRIVATE" not in str(response)
    runtime.rotator.clear_cooldown.assert_not_called()


def test_expiry_time_tracks_expired_state():
    store = MagicMock()
    store.list_accounts.return_value = [
        AccountMeta(id="test", name="Test", email=None, created_at="2026-01-01")
    ]
    rotator = AccountRotator(store)
    rotator.add_account("test")
    assert rotator.get_all_stats()["test"]["last_session_expired"] is None
    stats = rotator.get_account_stats("test")
    stats.session_expired = True
    stats.last_session_expired = 1704067200.0
    row = rotator.get_all_stats()["test"]
    assert row["last_session_expired"] == "2024-01-01T00:00:00+00:00"
    stats.clear_cooldown()
    assert rotator.get_all_stats()["test"]["last_session_expired"] is None
