"""omada_password consumer tests (PAN-901). Omada API + rbw fully mocked."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.consumers.omada_password import OmadaPasswordConsumer
from secret_rotator.omada_api import OmadaError
from secret_rotator.schema import Consumer


def _consumer(**over):
    base = dict(
        kind="omada_password",
        omada_base_url="https://192.168.0.241:8043",
        omada_target_user="omada-svc-readonly",
        omada_admin_key_ref="vw://omada-svc-admin",
    )
    base.update(over)
    return Consumer(**base)


def test_apply_success_pushes_password():
    c = _consumer()
    fake_client = MagicMock()
    fake_client.find_user_id.return_value = "uid123"
    with patch("secret_rotator.consumers.omada_password._rbw_get", return_value="admin-pw"), \
         patch("secret_rotator.consumers.omada_password.OmadaClient", return_value=fake_client):
        status, target = OmadaPasswordConsumer().apply(c, "new-rotated-pw")
    assert status == "ok"
    assert "omada-svc-readonly" in target
    fake_client.login.assert_called_once_with("omada-svc-admin", "admin-pw")
    fake_client.find_user_id.assert_called_once_with("omada-svc-readonly")
    fake_client.set_user_password.assert_called_once_with("uid123", "new-rotated-pw")


def test_dry_run_does_not_touch_api():
    c = _consumer()
    with patch("secret_rotator.consumers.omada_password.OmadaClient") as mc, \
         patch("secret_rotator.consumers.omada_password._rbw_get") as mr:
        status, target = OmadaPasswordConsumer().apply(c, "x", dry_run=True)
    assert status == "skipped"
    mc.assert_not_called()
    mr.assert_not_called()


def test_missing_fields_fail():
    c = _consumer(omada_target_user=None)
    status, err = OmadaPasswordConsumer().apply(c, "x")
    assert status == "fail"
    assert "requires" in err


def test_admin_ref_must_be_vw():
    c = _consumer(omada_admin_key_ref="env://OMADA_ADMIN")
    status, err = OmadaPasswordConsumer().apply(c, "x")
    assert status == "fail"
    assert "vw://" in err


def test_rbw_unavailable_fails():
    c = _consumer()
    with patch("secret_rotator.consumers.omada_password._rbw_get", return_value=None):
        status, err = OmadaPasswordConsumer().apply(c, "x")
    assert status == "fail"
    assert "admin credential" in err


def test_owner_gated_patch_surfaces_as_fail():
    """If Admin role can't modify users (Owner-only), set_user_password raises
    OmadaError → consumer returns fail. vault-before-push means vault already has
    the new value; account still works with the old one (recoverable, not lockout)."""
    c = _consumer()
    fake_client = MagicMock()
    fake_client.find_user_id.return_value = "uid123"
    fake_client.set_user_password.side_effect = OmadaError("PATCH /users/uid123 errorCode=-1 permission denied")
    with patch("secret_rotator.consumers.omada_password._rbw_get", return_value="admin-pw"), \
         patch("secret_rotator.consumers.omada_password.OmadaClient", return_value=fake_client):
        status, err = OmadaPasswordConsumer().apply(c, "new-pw")
    assert status == "fail"
    assert "permission denied" in err


def test_login_failure_surfaces_as_fail():
    c = _consumer()
    fake_client = MagicMock()
    fake_client.login.side_effect = OmadaError("login errorCode=-1")
    with patch("secret_rotator.consumers.omada_password._rbw_get", return_value="admin-pw"), \
         patch("secret_rotator.consumers.omada_password.OmadaClient", return_value=fake_client):
        status, err = OmadaPasswordConsumer().apply(c, "new-pw")
    assert status == "fail"
    fake_client.set_user_password.assert_not_called()
