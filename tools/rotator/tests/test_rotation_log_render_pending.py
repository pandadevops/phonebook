"""rotation_log render: verifier=None should render as (status=pending) not literal None."""
from secret_rotator.consumers.rotation_log import render_default_block


def test_verifier_status_none_renders_as_pending():
    block = render_default_block(
        secret_name="x", provider_kind="local", key_id=None,
        consumers_attempted=1, consumers_ok=1, consumers_failed=0,
        verifier_kind="tg_get_me", verifier_status=None,
    )
    assert "(status=pending)" in block
    assert "(status=None)" not in block


def test_verifier_status_ok_renders_verbatim():
    block = render_default_block(
        secret_name="x", provider_kind="local", key_id=None,
        consumers_attempted=1, consumers_ok=1, consumers_failed=0,
        verifier_kind="tg_get_me", verifier_status="ok",
    )
    assert "(status=ok)" in block


def test_no_verifier_kind_omits_line_entirely():
    block = render_default_block(
        secret_name="x", provider_kind="local", key_id=None,
        consumers_attempted=1, consumers_ok=1, consumers_failed=0,
        verifier_kind=None, verifier_status=None,
    )
    assert "Verifier:" not in block
