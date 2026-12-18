"""Tests for Location pydantic model + Secret.locations[] + Manifest SoT validator (PAN-762)."""
from __future__ import annotations

import warnings

import pytest
from pydantic import ValidationError

from secret_rotator.schema import (
    Consumer,
    Location,
    Manifest,
    Provider,
    Secret,
)


# --- Task 1: Location pydantic model -----------------------------------------


def test_location_rbw_form():
    loc = Location(
        host="mac",
        format="rbw",
        role="source_of_truth",
        vault_item="anthropic-api-key",
    )
    assert loc.host == "mac"
    assert loc.format == "rbw"
    assert loc.role == "source_of_truth"
    assert loc.vault_item == "anthropic-api-key"


def test_location_sops_form():
    loc = Location(
        host="mac",
        format="sops",
        role="source_of_truth",
        path=".secrets.yaml",
        key="anthropic_api_key",
    )
    assert loc.format == "sops"
    assert loc.path == ".secrets.yaml"
    assert loc.key == "anthropic_api_key"


def test_location_env_var_consumer():
    loc = Location(
        host="pi5",
        format="env_var",
        role="consumer",
        path="/opt/wa-agent/.env",
        var="ANTHROPIC_API_KEY",
    )
    assert loc.format == "env_var"
    assert loc.path == "/opt/wa-agent/.env"
    assert loc.var == "ANTHROPIC_API_KEY"


def test_location_accepts_awayserver01_host():
    # awayserver01 — Docker Mailserver host (OCI x86, 141.148.91.102); the
    # oci-email-delivery-agency-smtp flat_file consumer lives there.
    loc = Location(
        host="awayserver01",
        format="flat_file",
        role="consumer",
        path="/srv/incoming-mail/config/postfix-sasl-password.cf",
    )
    assert loc.host == "awayserver01"
    assert loc.format == "flat_file"


def test_location_still_rejects_unknown_host():
    with pytest.raises(ValidationError, match="host"):
        Location(
            host="Invalid Host!",  # type: ignore[arg-type]
            format="rbw",
            role="source_of_truth",
            vault_item="x",
        )


def test_manifest_allowed_hosts_rejects_unlisted_host():
    with pytest.raises(ValidationError, match="allowed_hosts"):
        Manifest(
            schema_version=2,
            allowed_hosts=["mac", "pi5"],
            secrets=[
                Secret(
                    name="demo-s",
                    provider=Provider(kind="manual"),
                    consumers=[Consumer(kind="manual")],
                    locations=[
                        Location(
                            host="unknown-box",
                            format="rbw",
                            role="source_of_truth",
                            vault_item="demo",
                        )
                    ],
                )
            ],
        )


def test_location_rejects_value_field():
    with pytest.raises(ValidationError, match="forbidden"):
        Location(
            host="mac",
            format="rbw",
            role="source_of_truth",
            vault_item="x",
            value="sk-ant-actualtoken",  # type: ignore[call-arg]
        )


@pytest.mark.parametrize(
    "bad_field",
    [
        "length",
        "char_class",
        "prefix",
        "suffix",
        "first4",
        "last4",
        "expires_at",
        "expires_at_iso",
        "expires_at_unix",
        "vault_uuid",
        "item_uuid",
        "value",
        "token",
        "secret",
        "password",
        "line",
        "line_number",
        "offset",
        "byte_offset",
        "banner",
        "version_string",
    ],
)
def test_location_rejects_oracle_fields(bad_field):
    base = {
        "host": "mac",
        "format": "rbw",
        "role": "source_of_truth",
        "vault_item": "x",
        bad_field: "oracle",
    }
    with pytest.raises(ValidationError, match="forbidden"):
        Location(**base)


def test_location_rejects_format_mismatch_vault_item_on_env_var():
    with pytest.raises(ValidationError):
        Location(
            host="pi5",
            format="env_var",
            role="consumer",
            path="/opt/wa-agent/.env",
            var="X",
            vault_item="leaked-from-rbw-context",
        )


def test_location_rejects_ssh_key_paired_with_hostname_env_var():
    # At Location level alone, ssh_key with path is accepted; the pair check
    # lives at Manifest level (Task 3). This test asserts Location itself is OK.
    loc = Location(
        host="atlas",
        format="ssh_key",
        role="consumer",
        path="/root/.ssh/id_ed25519",
    )
    assert loc.format == "ssh_key"


# --- Task 2: Secret.locations[] + canary + consumers_doc ---------------------


def _minimal_provider():
    return Provider(kind="manual")


def _generate_provider():
    # non-manual provider: the mac-SoT invariant applies to these
    return Provider(kind="generate")


def _minimal_consumer():
    return Consumer(kind="rotation_log", log_file="docs/security/rotation-events.md")


def test_secret_locations_default_empty():
    s = Secret(
        name="canary-x",
        provider=_minimal_provider(),
        consumers=[_minimal_consumer()],
    )
    assert s.locations == []
    assert s.canary is False


def test_secret_canary_flag_settable():
    s = Secret(
        name="canary-x",
        provider=_minimal_provider(),
        consumers=[_minimal_consumer()],
        canary=True,
    )
    assert s.canary is True


def test_secret_accepts_locations_list():
    locs = [
        Location(host="mac", format="rbw", role="source_of_truth", vault_item="x"),
        Location(host="pi5", format="env_var", role="consumer", path="/etc/x.env", var="X"),
    ]
    s = Secret(
        name="multi-loc",
        provider=_minimal_provider(),
        consumers=[_minimal_consumer()],
        locations=locs,
    )
    assert len(s.locations) == 2
    assert s.locations[0].role == "source_of_truth"


def test_secret_consumers_doc_optional():
    s = Secret(
        name="x",
        provider=_minimal_provider(),
        consumers=[_minimal_consumer()],
        consumers_doc="docs/security/PHONEBOOK.md#anthropic-api-key",
    )
    assert s.consumers_doc == "docs/security/PHONEBOOK.md#anthropic-api-key"


# --- Task 3: Module-level SoT validator + ssh_key↔hostname pair check --------


def _mac_rbw_sot_loc(name="x-item"):
    return Location(host="mac", format="rbw", role="source_of_truth", vault_item=name)


def test_manifest_v1_warns_on_missing_sot():
    s = Secret(
        name="no-sot",
        provider=_generate_provider(),
        consumers=[_minimal_consumer()],
        locations=[],
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        Manifest(schema_version=1, secrets=[s])
    assert any("source_of_truth" in str(w.message) for w in caught)


def test_manifest_v2_raises_on_missing_sot():
    s = Secret(
        name="no-sot",
        provider=_generate_provider(),
        consumers=[_minimal_consumer()],
        locations=[],
    )
    with pytest.raises(ValidationError, match="source_of_truth"):
        Manifest(schema_version=2, secrets=[s])


def test_manifest_v2_manual_provider_exempt_from_sot():
    # operator-held manual secrets (value pasted into a UI the rotator cannot
    # reach) have no vault SoT by design — see syno-services-resend-key;
    # the invariant must not fire for them (PAN-354 schema v2).
    s = Secret(
        name="operator-held",
        provider=_minimal_provider(),
        consumers=[_minimal_consumer()],
        locations=[],
    )
    Manifest(schema_version=2, secrets=[s])  # should not raise


def test_manifest_v2_canary_exempt():
    s = Secret(
        name="canary-x",
        provider=_minimal_provider(),
        consumers=[_minimal_consumer()],
        canary=True,
        locations=[],
    )
    # Should not raise
    Manifest(schema_version=2, secrets=[s])


def test_manifest_v2_passes_with_mac_rbw_sot():
    s = Secret(
        name="ok",
        provider=_minimal_provider(),
        consumers=[_minimal_consumer()],
        locations=[_mac_rbw_sot_loc("ok-item")],
    )
    Manifest(schema_version=2, secrets=[s])


def test_pair_validator_rejects_ssh_key_with_hostname_var():
    s = Secret(
        name="dangerous-pair",
        provider=_minimal_provider(),
        consumers=[_minimal_consumer()],
        locations=[
            _mac_rbw_sot_loc(),
            Location(host="atlas", format="ssh_key", role="consumer",
                     path="/root/.ssh/id_ed25519"),
            Location(host="atlas", format="env_var", role="consumer",
                     path="/etc/x.env", var="TARGET_HOSTNAME"),
        ],
    )
    with pytest.raises(ValidationError, match=r"ssh_key.*HOST"):
        Manifest(schema_version=1, secrets=[s])
