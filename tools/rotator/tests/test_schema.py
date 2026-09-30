"""Schema validation tests."""
from datetime import date, timedelta

import pytest
from secret_rotator.schema import (
    Consumer,
    Manifest,
    Provider,
    Rotation,
    Secret,
)


def make_secret(last_rotated=None, cadence=90, name="t1") -> Secret:
    return Secret(
        name=name,
        provider=Provider(kind="local", length=32),
        consumers=[Consumer(kind="sops", sops_path="secrets/x.sops.yaml", sops_field="X")],
        rotation=Rotation(cadence_days=cadence),
        last_rotated=last_rotated,
    )


class TestSecretStatus:
    def test_never_rotated(self):
        s = make_secret(last_rotated=None)
        assert s.status() == "never"
        assert s.days_until_due() is None

    def test_current_recent_rotation(self):
        s = make_secret(last_rotated=date.today() - timedelta(days=10), cadence=90)
        assert s.status() == "current"
        assert s.days_until_due() == 80

    def test_warn_within_14d(self):
        s = make_secret(last_rotated=date.today() - timedelta(days=80), cadence=90)
        assert s.status() == "warn"

    def test_warn_at_boundary(self):
        s = make_secret(last_rotated=date.today() - timedelta(days=76), cadence=90)
        assert s.status() == "warn"  # 14d remaining

    def test_overdue(self):
        s = make_secret(last_rotated=date.today() - timedelta(days=120), cadence=90)
        assert s.status() == "overdue"
        assert s.days_until_due() == -30


class TestManifest:
    def test_by_name_finds_secret(self):
        m = Manifest(secrets=[make_secret(name="alpha"), make_secret(name="beta")])
        assert m.by_name("alpha").name == "alpha"
        assert m.by_name("zzz") is None

    def test_by_status_filters(self):
        m = Manifest(secrets=[
            make_secret(name="a", last_rotated=date.today()),  # current
            make_secret(name="b", last_rotated=date.today() - timedelta(days=120)),  # overdue
        ])
        assert len(m.by_status("current")) == 1
        assert len(m.by_status("overdue")) == 1
        assert m.by_status("overdue")[0].name == "b"

    def test_schema_version_default(self):
        m = Manifest(secrets=[])
        assert m.schema_version == 1


class TestProvider:
    def test_local_default_charset(self):
        p = Provider(kind="local")
        assert p.charset == "base64"
        assert p.length == 32

    def test_saas_with_admin_key_ref(self):
        p = Provider(kind="saas-anthropic", admin_key_ref="vw://anthropic-admin-key")
        assert p.kind == "saas-anthropic"
        assert p.admin_key_ref == "vw://anthropic-admin-key"


class TestConsumer:
    def test_sops_consumer(self):
        c = Consumer(kind="sops", sops_path="secrets/x.sops.yaml", sops_field="X")
        assert c.kind == "sops"
        assert c.restart == []

    def test_render_consumer_with_verify(self):
        from secret_rotator.schema import Verify
        c = Consumer(
            kind="render",
            service_id="srv-xxx",
            env_var="API_KEY",
            verify=Verify(kind="http_200", url="https://example.com/health"),
        )
        assert c.verify.kind == "http_200"
