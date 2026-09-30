"""omada_login verifier tests (PAN-901). verify_login mocked."""
from __future__ import annotations

from unittest.mock import patch

from secret_rotator.schema import Verify
from secret_rotator.verifiers.omada_login import OmadaLoginVerifier


def _verify(**over):
    base = dict(kind="omada_login", omada_base_url="https://192.168.0.241:8043", omada_target_user="omada-svc-readonly")
    base.update(over)
    return Verify(**base)


def test_login_ok():
    with patch("secret_rotator.verifiers.omada_login.verify_login", return_value=(True, None)):
        status, err = OmadaLoginVerifier().check(_verify(), new_value="new-pw")
    assert status == "ok"
    assert err is None


def test_login_fail():
    with patch("secret_rotator.verifiers.omada_login.verify_login", return_value=(False, "login errorCode=-1")):
        status, err = OmadaLoginVerifier().check(_verify(), new_value="bad-pw")
    assert status == "fail"
    assert "omada-svc-readonly" in err


def test_missing_fields_fail():
    status, err = OmadaLoginVerifier().check(_verify(omada_target_user=None), new_value="x")
    assert status == "fail"
    assert "requires" in err


def test_verify_login_passes_new_value():
    captured = {}

    def fake(base, user, pw, timeout=40):
        captured.update(base=base, user=user, pw=pw)
        return True, None

    with patch("secret_rotator.verifiers.omada_login.verify_login", side_effect=fake):
        OmadaLoginVerifier().check(_verify(), new_value="the-new-rotated-pw")
    assert captured["pw"] == "the-new-rotated-pw"
    assert captured["user"] == "omada-svc-readonly"
