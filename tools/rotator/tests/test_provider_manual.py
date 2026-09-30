"""ManualProvider tests — pin subprocess mocked + validation guards."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.providers.manual_provider import (
    DEFAULT_MIN_LEN,
    ManualProvider,
    _derive_key_id,
    _validate,
)
from secret_rotator.schema import Provider


@pytest.fixture
def provider() -> ManualProvider:
    return ManualProvider()


def _mock_pin(value: str):
    """Patch shutil.which + subprocess.run to return the given value from pin."""
    return [
        patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/pin"),
        patch(
            "secret_rotator.providers.manual_provider.subprocess.run",
            return_value=MagicMock(returncode=0, stdout=value + "\n", stderr=""),
        ),
    ]


def test_create_returns_value_and_key_id(provider: ManualProvider):
    p = Provider(kind="manual", key_name="some-secret", min_length=8)
    long = "abcdef1234567890"  # 16 chars
    with _mock_pin(long)[0], _mock_pin(long)[1]:
        value, key_id = provider.create_new_value(p)
    assert value == long
    assert key_id.startswith("manual-")


def test_telegram_key_id_uses_bot_id(provider: ManualProvider):
    p = Provider(kind="saas-telegram", key_name="tg-bot-foo")
    tok = "123456789:AAH-randomstuffbutlongenough-1234567890"
    with _mock_pin(tok)[0], _mock_pin(tok)[1]:
        _value, key_id = provider.create_new_value(p)
    assert key_id == "tg-bot-123456789"


def test_pin_missing_raises(provider: ManualProvider):
    p = Provider(kind="manual", key_name="x")
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="pin not on PATH"):
            provider.create_new_value(p)


def test_pin_cancelled_raises(provider: ManualProvider):
    p = Provider(kind="manual", key_name="x")
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/pin"), \
         patch("secret_rotator.providers.manual_provider.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="cancelled")
        with pytest.raises(RuntimeError, match="pin dialog"):
            provider.create_new_value(p)


def test_pin_empty_value_raises(provider: ManualProvider):
    p = Provider(kind="manual", key_name="x")
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/pin"), \
         patch("secret_rotator.providers.manual_provider.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="   \n", stderr="")
        with pytest.raises(RuntimeError, match="empty value"):
            provider.create_new_value(p)


def test_pin_255_char_truncation_raises(provider: ManualProvider):
    """pinentry-mac truncates at 255 chars (Assuan buffer); a value at exactly
    that boundary is almost certainly a cut-off secret (e.g. n8n JWT). Refuse
    it and direct the operator to the no-limit rbw-edit capture path."""
    p = Provider(kind="manual", key_name="x")
    truncated = "e" * 255
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/pin"), \
         patch("secret_rotator.providers.manual_provider.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=truncated + "\n", stderr="")
        with pytest.raises(RuntimeError, match="255"):
            provider.create_new_value(p)


def test_pin_254_char_value_accepted(provider: ManualProvider):
    """Boundary: 254 chars is below the truncation limit — must pass through
    (guards only the exact-255 cut-off case, no off-by-one over-rejection)."""
    p = Provider(kind="manual", key_name="x")
    ok = "e" * 254
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/pin"), \
         patch("secret_rotator.providers.manual_provider.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=ok + "\n", stderr="")
        value, _ = provider.create_new_value(p)
        assert value == ok


def test_revoke_old_is_noop(provider: ManualProvider):
    p = Provider(kind="manual", key_name="x")
    assert provider.revoke_old(p, "anything") is None
    assert provider.revoke_old(p, None) is None


def test_derive_key_id_telegram_non_numeric_falls_back():
    assert _derive_key_id("saas-telegram", "abcdef:xyz").startswith("manual-")
    assert _derive_key_id("saas-openai", "sk-abcdef123456").startswith("manual-")


def test_validate_rejects_short_value():
    p = Provider(kind="manual", key_name="x", min_length=20)
    with pytest.raises(RuntimeError, match="length 8 < required 20"):
        _validate("12345678", p)


def test_validate_default_floor_per_kind():
    # saas-telegram default floor = 35
    p = Provider(kind="saas-telegram", key_name="x")
    with pytest.raises(RuntimeError, match=f"required {DEFAULT_MIN_LEN['saas-telegram']}"):
        _validate("123:short", p)


def test_validate_pattern_match():
    p = Provider(
        kind="manual",
        key_name="db-url",
        min_length=20,
        value_pattern=r"^postgres(ql)?://",
    )
    # Right format passes
    _validate("postgresql://user:pass@host:5432/db", p)
    # Wrong format rejected
    with pytest.raises(RuntimeError, match="does not match pattern"):
        _validate("mysql://user:pass@host:3306/db", p)


def test_create_requires_key_name(provider: ManualProvider):
    p = Provider(kind="manual")  # no key_name
    with pytest.raises(RuntimeError, match="requires provider.key_name"):
        provider.create_new_value(p)


def test_create_validates_post_capture(provider: ManualProvider):
    """Value passes pin but fails length floor → RuntimeError, no leak."""
    p = Provider(kind="manual", key_name="db-url", min_length=20,
                 value_pattern=r"^postgres://")
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/pin"), \
         patch("secret_rotator.providers.manual_provider.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="shorttkn\n", stderr="")
        with pytest.raises(RuntimeError, match="length 8"):
            provider.create_new_value(p)


def test_vw_fetch_prefers_vault(provider: ManualProvider, monkeypatch):
    """When admin_key_ref is vw://X and rbw returns value, skip pin entirely."""
    p = Provider(
        kind="manual",
        key_name="foo",
        admin_key_ref="vw://Foo Item",
        min_length=8,
    )
    monkeypatch.delenv("ROTATOR_NO_VW", raising=False)
    long = "abcdef1234567890"
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/rbw"), \
         patch("secret_rotator.providers.manual_provider.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=long + "\n", stderr="")
        value, _key_id = provider.create_new_value(p)
    assert value == long
    # rbw was called with item name, NOT pin
    args = mock_run.call_args[0][0]
    assert args[0] == "rbw" and args[1] == "get" and args[2] == "Foo Item"


def test_vw_fetch_falls_back_to_pin_on_failure(provider: ManualProvider, monkeypatch):
    p = Provider(kind="manual", key_name="foo", admin_key_ref="vw://Missing Item", min_length=8)
    monkeypatch.delenv("ROTATOR_NO_VW", raising=False)
    long = "abcdef1234567890"
    call_count = {"n": 0}
    def fake_run(*args, **kwargs):
        call_count["n"] += 1
        cmd = args[0]
        if cmd[0] == "rbw":
            return MagicMock(returncode=1, stdout="", stderr="not found")
        # pin path
        return MagicMock(returncode=0, stdout=long + "\n", stderr="")
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/rbw"), \
         patch("secret_rotator.providers.manual_provider.subprocess.run", side_effect=fake_run):
        value, _ = provider.create_new_value(p)
    assert value == long
    assert call_count["n"] == 2  # rbw try + pin fallback


def test_vw_fetch_disabled_by_env(provider: ManualProvider, monkeypatch):
    p = Provider(kind="manual", key_name="foo", admin_key_ref="vw://X", min_length=8)
    monkeypatch.setenv("ROTATOR_NO_VW", "1")
    long = "abcdef1234567890"
    with patch("secret_rotator.providers.manual_provider.shutil.which", return_value="/usr/local/bin/pin"), \
         patch("secret_rotator.providers.manual_provider.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=long + "\n", stderr="")
        provider.create_new_value(p)
    # rbw NOT called — went straight to pin
    args = mock_run.call_args[0][0]
    assert args[0] == "pin"
