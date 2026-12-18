from unittest.mock import patch, MagicMock
from phonebook import readers


def test_rbw_reader_pipes_to_stdin(monkeypatch):
    fake_proc = MagicMock(returncode=0)
    spawned = {}

    def fake_popen(args, **kwargs):
        spawned["args"] = args
        spawned["kwargs"] = kwargs
        return fake_proc

    monkeypatch.setattr("subprocess.Popen", fake_popen)
    monkeypatch.setattr("phonebook.readers._rbw_get_value", lambda v: "FAKE-VALUE-1234")

    rc = readers.run_rbw_form(vault_item="x", cmd=["curl", "-H", "Authorization: Bearer @-", "https://example"],
                               prefer_stdin=True)
    assert rc == 0
    assert all("FAKE-VALUE-1234" not in str(a) for a in spawned["args"])


def test_no_tmp_file_written(monkeypatch, tmp_path):
    """Invariant 2: helper NEVER writes value to a tmp file."""
    fake_proc = MagicMock(returncode=0)
    monkeypatch.setattr("subprocess.Popen", lambda a, **k: fake_proc)
    monkeypatch.setattr("phonebook.readers._rbw_get_value", lambda v: "SENTINEL-NO-TMP-FILE-12345")
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    readers.run_rbw_form(vault_item="x", cmd=["true"], prefer_stdin=True)
    for f in tmp_path.rglob("*"):
        if f.is_file():
            body = f.read_text(errors="replace")
            assert "SENTINEL-NO-TMP-FILE-12345" not in body, f"value leaked to {f}"


def test_log_file_records_key_only_no_value(tmp_path, monkeypatch):
    """Invariant 5: lookup log records key/hit/format/exit_code, NEVER value."""
    from phonebook.resolve import _log_lookup
    monkeypatch.setenv("HOME", str(tmp_path))
    _log_lookup(name="my-key", fmt="rbw", exit_code=0)
    log_path = tmp_path / ".local" / "state" / "phonebook" / "lookups.log"
    assert log_path.exists()
    text = log_path.read_text()
    assert "key=my-key" in text
    assert "format=rbw" in text
    assert "hit=true" in text
    assert "exit_code=0" in text
    import re
    assert not re.search(r"value=", text)
    assert not re.search(r"secret=", text)
    assert not re.search(r"token=", text)


def test_value_never_in_parent_shell_env(monkeypatch):
    """Invariant 3: helper does not set value in CURRENT process env."""
    import os as os_mod
    fake_proc = MagicMock(returncode=0)
    monkeypatch.setattr("subprocess.Popen", lambda a, **k: fake_proc)
    monkeypatch.setattr("phonebook.readers._rbw_get_value", lambda v: "SENTINEL-PARENT-ENV-9876")
    readers.run_rbw_form(vault_item="x", cmd=["true"], prefer_stdin=True)
    for k, v in os_mod.environ.items():
        assert "SENTINEL-PARENT-ENV-9876" not in v, f"value leaked to parent env var {k}"


def test_sops_failure_propagates_nonzero(monkeypatch):
    """sops exits non-zero → helper returns sops's exit code, kills consumer."""
    from unittest.mock import MagicMock
    src = MagicMock(returncode=2, stdout=MagicMock())
    consumer_killed = {"called": False}
    consumer = MagicMock(returncode=0)
    def fake_kill(): consumer_killed["called"] = True
    consumer.kill = fake_kill

    call_order = []
    def fake_popen(args, **kwargs):
        if args[0] == "sops":
            call_order.append("sops")
            return src
        call_order.append("consumer")
        return consumer
    monkeypatch.setattr("subprocess.Popen", fake_popen)
    rc = readers.run_sops_form("x.yaml", "k", ["curl", "@-"])
    assert rc == 2, f"expected sops exit code 2, got {rc}"
    assert consumer_killed["called"], "consumer process should have been killed"


def test_json_field_failure_propagates_nonzero(monkeypatch):
    """jq exits non-zero → helper returns jq's exit code, kills consumer."""
    from unittest.mock import MagicMock
    src = MagicMock(returncode=3, stdout=MagicMock())
    consumer = MagicMock(returncode=0)
    consumer_killed = {"called": False}
    def fake_kill(): consumer_killed["called"] = True
    consumer.kill = fake_kill

    def fake_popen(args, **kwargs):
        if args[0] == "jq":
            return src
        return consumer
    monkeypatch.setattr("subprocess.Popen", fake_popen)
    rc = readers.run_json_field_form("x.json", "k", ["true"])
    assert rc == 3
    assert consumer_killed["called"]
