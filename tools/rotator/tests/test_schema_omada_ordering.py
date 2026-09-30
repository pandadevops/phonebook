"""PAN-901 vault-before-push ordering invariant tests."""
from __future__ import annotations

import pytest

from secret_rotator.schema import Manifest


def _secret(consumers):
    return {
        "name": "omada-svc-readonly",
        "classification": "infra-admin",
        "provider": {"kind": "generate", "key_name": "omada-svc-readonly", "generate_recipe": "random", "length": 32},
        "consumers": consumers,
        "rotation": {"cadence_days": 180, "grace_period_sec": 0},
        "locations": [{"host": "mac", "format": "rbw", "role": "source_of_truth", "vault_item": "omada-svc-readonly"}],
    }


_VW = {"kind": "vw_entry", "vw_item_name": "omada-svc-readonly", "vw_field": "password"}
_OMADA = {
    "kind": "omada_password",
    "omada_base_url": "https://192.168.0.241:8043",
    "omada_target_user": "omada-svc-readonly",
    "omada_admin_key_ref": "vw://omada-svc-admin",
}


def test_vw_before_omada_ok():
    m = Manifest.model_validate({"schema_version": 1, "secrets": [_secret([_VW, _OMADA])]})
    assert m.by_name("omada-svc-readonly") is not None


def test_omada_before_vw_rejected():
    with pytest.raises(ValueError, match="vault-before-push"):
        Manifest.model_validate({"schema_version": 1, "secrets": [_secret([_OMADA, _VW])]})


def test_omada_without_vw_rejected():
    with pytest.raises(ValueError, match="vault-before-push"):
        Manifest.model_validate({"schema_version": 1, "secrets": [_secret([_OMADA])]})
