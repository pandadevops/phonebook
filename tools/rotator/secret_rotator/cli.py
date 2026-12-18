"""secret-rotate CLI — Phase 3 adds rotate/abort. Phase 7 adds rotate-due.

Read-only (Phase 2):
  list                — list all secrets in manifest with status
  show <name>         — show full details of one secret
  audit overdue       — list overdue/warn items
  audit matrix        — secret × host × consumer access matrix
  audit stuck         — list stuck rotation state files (>7d in non-final state)

Mutating (Phase 3):
  rotate <name>       — drive a rotation through the state machine
  rotate <name> --dry-run    — preview only, no mutations
  rotate <name> --resume     — pick up an in-flight rotation
  abort <name>        — mark in-flight state as aborted (non-destructive)

Cadence-trigger (Phase 7 / PAN-498):
  rotate-due          — list overdue items + classify auto-eligible vs operator-gated
  rotate-due --auto   — actually rotate every auto-eligible overdue secret
"""
from __future__ import annotations

import logging
from datetime import date
from pathlib import Path
from typing import Optional

import typer
import yaml
from rich.console import Console
from rich.table import Table

from secret_rotator.schema import Manifest, Secret

# PAN-476/PAN-477 leak guard — silence third-party HTTP libraries that emit
# INFO-level logs containing full request URLs. Telegram and other APIs
# carry the bearer token in the URL path, so an unmuted INFO line dumps
# the secret to stderr / log aggregators / pytest output.
# Verifiers should also avoid such libraries (tg_get_me uses urllib for
# this reason); this is defense-in-depth.
for _noisy in ("httpx", "httpcore", "urllib3", "requests"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

app = typer.Typer(no_args_is_help=True, help="Secret rotator CLI (PAN-354).")
audit_app = typer.Typer(no_args_is_help=True, help="Audit subcommands.")
runner_app = typer.Typer(no_args_is_help=True, help="Unattended runner commands.")
service_app = typer.Typer(no_args_is_help=True, help="Native OS service manager (launchd / systemd --user).")
app.add_typer(audit_app, name="audit")
app.add_typer(runner_app, name="runner")
app.add_typer(service_app, name="service")

_ROOT_MANIFEST: Optional[Path] = None


@app.callback()
def _root_options(
    manifest: Optional[Path] = typer.Option(
        None,
        "--manifest",
        help="Path to secrets-manifest.yaml (accepted before or after subcommands).",
    ),
) -> None:
    global _ROOT_MANIFEST
    _ROOT_MANIFEST = manifest


def _resolve_manifest(manifest: Optional[Path]) -> Path:
    return find_manifest_path(manifest or _ROOT_MANIFEST)

# 2026-09-21 fix: restore the administrator-approved narrow `manifest add-source`
# op (ac3794c) that was dropped from this branch during the TypeSafe merge rebase.
from secret_rotator.manifest_manager import manifest_app  # noqa: E402
from secret_rotator.paths import find_manifest_path  # noqa: E402
app.add_typer(manifest_app, name="manifest")

console = Console()

# PAN-762 — ssh_env Consumer.host resolution maps. Module-level constants so
# they aren't rebuilt per-consumer in the backfill loop. Update both maps when
# fleet topology changes (see CLAUDE.md "Infrastructure Fleet" table).
_SSH_HOST_IP_MAP = {
    "192.168.0.242": "pi5",
    "192.168.0.241": "pi4",
    "192.168.0.243": "atlas",
    "192.168.0.240": "dreamfyre",
    "192.168.10.8": "artemis",
}
_SSH_HOST_NAME_MAP = {
    "pi5": "pi5",
    "pi4": "pi4",
    "mediaserver": "pi4",
    "atlas": "atlas",
    "artemis": "artemis",
    "dreamfyre": "dreamfyre",
}


def _load_redact():
    """Return leakguard.redact.redact, or raise. Never returns a no-op.

    `redact` is the bottom layer of this stack and lives in `leakguard`, a
    sibling of `tools/rotator` under `tools/`. It used to live in
    `tools/phonebook`; the import moved because a redaction primitive buried in
    the middle package inverts the layering (see leakguard's docstring).

    The import is attempted twice on purpose. The sibling is not necessarily on
    sys.path: CI and the dev env both install it editable, yet a bare
    `python -m` from a fresh checkout resolves neither. The second attempt
    anchors on __file__ rather than cwd, so the result does not depend on
    where the command was invoked from — `find_manifest_path()` walks up from
    cwd, so this command is routinely run from several directories.

    `redact` is declared a hard dependency in pyproject.toml, so this fallback
    is a boot-time diagnostic for a broken checkout, not a supported install
    mode. It stays only because the failure it guards is an unredacted
    PHONEBOOK.md written to disk.
    """
    try:
        from leakguard.redact import redact
    except ImportError:
        tools_dir = Path(__file__).resolve().parents[2]
        if not (tools_dir / "leakguard" / "redact.py").exists():
            raise RuntimeError(
                "cannot locate tools/leakguard/redact.py "
                f"(looked in {tools_dir}); phonebook regen refuses to write an "
                "unredacted PHONEBOOK.md. Fix with: "
                "bash scripts/install-phonebook.sh"
            ) from None
        import sys

        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        try:
            from leakguard.redact import redact
        except ImportError as exc:
            raise RuntimeError(
                f"leakguard.redact is present at {tools_dir / 'leakguard'} but "
                f"failed to import ({exc}); refusing to write an unredacted "
                "PHONEBOOK.md."
            ) from exc
    return redact


# The canonical anchor lives in `paths.py` because `manifest_manager` needs the
# same rule and cannot import from this module. Re-exported here because every
# command in this file (and the test suite) already reaches for
# `secret_rotator.cli.find_manifest_path`.


def load_manifest(path: Optional[Path] = None) -> Manifest:
    p = _resolve_manifest(path)
    raw = yaml.safe_load(p.read_text())
    return Manifest.model_validate(raw)


@app.command("list")
def cmd_list(
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    status_filter: Optional[str] = typer.Option(None, "--status", help="Filter: never|current|warn|overdue"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured value-free JSON"),
):
    """List all secrets with rotation status."""
    import json
    from leakguard.redact import redact

    m = load_manifest(manifest or _ROOT_MANIFEST)
    today = date.today()
    rows = sorted(m.secrets, key=lambda s: (s.status(today) != "overdue", s.name))
    if json_out:
        filtered = [s for s in rows if not status_filter or s.status(today) == status_filter]
        payload = {
            "schema_version": 1,
            "ok": True,
            "exit_code": 0,
            "data": {
                "secrets": [
                    {
                        "name": s.name,
                        "classification": s.classification,
                        "provider": s.provider.kind,
                        "last_rotated": s.last_rotated.isoformat() if s.last_rotated else None,
                        "days_until_due": s.days_until_due(today),
                        "status": s.status(today),
                    }
                    for s in filtered
                ]
            },
            "warnings": [],
        }
        print(redact(json.dumps(payload, indent=2)))
        return

    table = Table(title=f"Secrets ({len(m.secrets)} total) — {today.isoformat()}")
    table.add_column("Name", style="cyan")
    table.add_column("Class")
    table.add_column("Provider")
    table.add_column("Last Rotated")
    table.add_column("Days Until Due", justify="right")
    table.add_column("Status")

    for s in rows:
        st = s.status(today)
        if status_filter and st != status_filter:
            continue
        days = s.days_until_due(today)
        days_str = "—" if days is None else str(days)
        st_color = {"overdue": "red", "warn": "yellow", "current": "green", "never": "magenta"}[st]
        table.add_row(
            s.name,
            s.classification,
            s.provider.kind,
            s.last_rotated.isoformat() if s.last_rotated else "—",
            days_str,
            f"[{st_color}]{st}[/{st_color}]",
        )

    console.print(table)


@app.command("show")
def cmd_show(
    name: str = typer.Argument(..., help="Secret name (must match manifest entry)"),
    manifest: Optional[Path] = typer.Option(None),
    json_out: bool = typer.Option(False, "--json", help="Emit structured value-free JSON"),
):
    """Show full detail of one secret (no values, just metadata)."""
    import json
    from leakguard.redact import redact

    m = load_manifest(manifest or _ROOT_MANIFEST)
    s = m.by_name(name)
    if s is None:
        if json_out:
            print(json.dumps({"schema_version": 1, "ok": False, "exit_code": 1, "data": {"error": f"Not found: {name}"}, "warnings": []}))
        else:
            console.print(f"[red]Not found:[/red] {name}")
            console.print(f"Available: {', '.join(sorted(x.name for x in m.secrets))}")
        raise typer.Exit(1)
    if json_out:
        payload = {
            "schema_version": 1,
            "ok": True,
            "exit_code": 0,
            "data": {
                "name": s.name,
                "owner": s.owner,
                "classification": s.classification,
                "provider": s.provider.kind,
                "cadence_days": s.rotation.cadence_days,
                "last_rotated": s.last_rotated.isoformat() if s.last_rotated else None,
                "last_verified": s.last_verified.isoformat() if s.last_verified else None,
                "status": s.status(),
                "consumers": [{"kind": c.kind, "host": c.host, "env_var": c.env_var} for c in s.consumers],
            },
            "warnings": [],
        }
        print(redact(json.dumps(payload, indent=2)))
        return

    console.print(f"[bold cyan]{s.name}[/bold cyan]")
    console.print(f"  owner:           {s.owner}")
    console.print(f"  classification:  {s.classification}")
    console.print(f"  provider:        {s.provider.kind}")
    if s.provider.admin_key_ref:
        console.print(f"    admin_key_ref: {s.provider.admin_key_ref}")
    if s.provider.key_name:
        console.print(f"    key_name:      {s.provider.key_name}")
    console.print(f"  rotation:        every {s.rotation.cadence_days}d, grace {s.rotation.grace_period_sec}s")
    console.print(f"  last_rotated:    {s.last_rotated or '—'}")
    console.print(f"  last_verified:   {s.last_verified or '—'}")
    console.print(f"  status:          {s.status()}")
    console.print(f"  consumers ({len(s.consumers)}):")
    for c in s.consumers:
        line = f"    - {c.kind}"
        if c.env_var:
            line += f"  env_var={c.env_var}"
        if c.host:
            line += f"  host={c.host}"
        if c.sops_path:
            line += f"  sops_path={c.sops_path}"
        if c.service_id:
            line += f"  service_id={c.service_id}"
        if c.n8n_credential_id:
            line += f"  n8n_credential_id={c.n8n_credential_id}"
        console.print(line)
    if s.notes:
        console.print(f"  notes: {s.notes}")


@audit_app.command("overdue")
def cmd_audit_overdue(manifest: Optional[Path] = typer.Option(None)):
    """List overdue + warn (≤14d to due) items."""
    m = load_manifest(manifest)
    today = date.today()
    overdue = m.by_status("overdue", today)
    warn = m.by_status("warn", today)
    never = m.by_status("never", today)

    if not (overdue or warn or never):
        console.print("[green]All secrets current.[/green]")
        return

    if overdue:
        console.print("\n[red bold]OVERDUE[/red bold]")
        for s in overdue:
            console.print(f"  {s.name}  rotated {s.last_rotated}  {-s.days_until_due(today)}d overdue (cadence {s.rotation.cadence_days}d)")
    if warn:
        console.print("\n[yellow bold]WARN (≤14d)[/yellow bold]")
        for s in warn:
            console.print(f"  {s.name}  rotated {s.last_rotated}  {s.days_until_due(today)}d remaining")
    if never:
        console.print("\n[magenta bold]NEVER ROTATED[/magenta bold]")
        for s in never:
            console.print(f"  {s.name}  cadence {s.rotation.cadence_days}d (no last_rotated set)")


@audit_app.command("matrix")
def cmd_audit_matrix(manifest: Optional[Path] = typer.Option(None)):
    """Secret × consumer access matrix — for SOC-2 quarterly review (CC6.1)."""
    m = load_manifest(manifest)
    table = Table(title="Access Matrix")
    table.add_column("Secret", style="cyan")
    table.add_column("Provider")
    table.add_column("Consumers (kind:target)")
    table.add_column("Cadence")

    for s in sorted(m.secrets, key=lambda x: x.name):
        consumers_str = "; ".join(
            f"{c.kind}:{c.host or c.service_id or c.sops_path or c.n8n_credential_id or '?'}"
            for c in s.consumers
        )
        table.add_row(s.name, s.provider.kind, consumers_str, f"{s.rotation.cadence_days}d")

    console.print(table)


@audit_app.command("stuck")
def cmd_audit_stuck(
    manifest: Optional[Path] = typer.Option(None),
    state_dir: Optional[Path] = typer.Option(None, help="Override state dir (default: tools/rotator/.state)"),
):
    """List stuck rotations — state files >7d in non-final step."""
    if state_dir is None:
        manifest_path = manifest or find_manifest_path()
        state_dir = manifest_path.parent / "tools" / "rotator" / ".state"

    if not state_dir.exists():
        console.print(f"[dim]No state dir at {state_dir} — no rotations in flight.[/dim]")
        return

    import json
    from datetime import datetime, timedelta, timezone

    from secret_rotator.state import scrub_text

    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    stuck = []
    for f in state_dir.glob("*.json"):
        try:
            data = json.loads(f.read_text())
            updated = datetime.fromisoformat(data.get("updated_at", "1970-01-01T00:00:00+00:00"))
            step = data.get("step", "?")
            if step not in ("done", "aborted") and updated < cutoff:
                stuck.append((f.stem, step, updated.isoformat()))
        except Exception as e:
            console.print(f"[red]Error parsing {f}: {scrub_text(str(e))}[/red]")

    if not stuck:
        console.print("[green]No stuck rotations.[/green]")
        return

    table = Table(title="Stuck Rotations")
    table.add_column("Name")
    table.add_column("Step")
    table.add_column("Last Updated")
    for name, step, ts in stuck:
        table.add_row(name, step, ts)
    console.print(table)
    console.print("\n[dim]Use `secret-rotate run --resume <name>` (Phase 3+) or `--abort <name>` to clear.[/dim]")


# --- PAN-762 step 7: audit backfill-locations ---------------------------------

def _derive_locations_from_consumers(consumers: list[dict], name: str = "?") -> list[dict]:
    """Mechanically derive Location dicts from a Secret's consumers list.

    Mapping rules (spec §6 R1 — D4 invariant rbw|sops at host=mac):
      - vw_entry   → host=mac, format=rbw, role=source_of_truth, vault_item
      - sops       → host=mac, format=sops, role=source_of_truth, path+key
      - n8n_credential → host=dreamfyre, format=n8n_credential, role=consumer
      - ssh_env (with host + env_path + env_var) → host-mapped env_var consumer

    Note: keychain consumers intentionally NOT mapped to a Location — D4
    invariant reserves source_of_truth to rbw|sops only; keychain entries
    must declare a sibling vw_entry consumer or be flagged as GAP.

    `name` is the secret name, used only for WARN messages on skipped consumers
    (unrecognized ssh_env host, sops missing sops_field). PAN-762.
    """
    out: list[dict] = []
    for c in consumers:
        kind = c.get("kind")
        if kind == "vw_entry" and c.get("vw_item_name"):
            out.append({
                "host": "mac",
                "format": "rbw",
                "role": "source_of_truth",
                "vault_item": c["vw_item_name"],
            })
        elif kind == "sops" and c.get("sops_path"):
            # PAN-762 — sops_field is required by Location validator; skip + warn
            # rather than write an invalid Location (key=None).
            if not c.get("sops_field"):
                typer.echo(
                    f"WARN {name}: sops consumer missing sops_field — skipping Location",
                    err=True,
                )
                continue
            out.append({
                "host": "mac",
                "format": "sops",
                "role": "source_of_truth",
                "path": c["sops_path"],
                "key": c["sops_field"],
            })
        elif kind == "n8n_credential" and c.get("n8n_credential_id"):
            out.append({
                "host": "dreamfyre",
                "format": "n8n_credential",
                "role": "consumer",
                "n8n_credential_id": c["n8n_credential_id"],
            })
        elif kind == "ssh_env" and c.get("host") and c.get("env_path") and c.get("env_var"):
            # Consumer.host is full ssh target ("d8vee@192.168.0.242" or "pi5"); resolve to host-key.
            raw_host = c["host"]
            target = raw_host.split("@", 1)[-1]  # strip optional user@
            h = _SSH_HOST_IP_MAP.get(target) or _SSH_HOST_NAME_MAP.get(target)
            if h is None:
                # PAN-762 — unrecognized host MUST NOT silently map to pi5.
                # Typos, new hosts, and IP changes all flow through here; with
                # --apply this would write factually-wrong Location entries.
                typer.echo(
                    f"WARN {name}: ssh_env host={raw_host!r} unrecognized — skipping Location",
                    err=True,
                )
                continue
            out.append({
                "host": h,
                "format": "env_var",
                "role": "consumer",
                "path": c["env_path"],
                "var": c["env_var"],
            })
    return out


@audit_app.command("backfill-locations")
def cmd_audit_backfill_locations(
    manifest: Optional[Path] = typer.Option(None, "--manifest"),
    dry_run: bool = typer.Option(False, "--dry-run"),
    apply: bool = typer.Option(False, "--apply"),
):
    """Derive locations[] mechanically from consumers[].

    PASS → emit Location list (host=mac SoT present). GAP → emit locations:[] + TODO.
    """
    if not (dry_run or apply):
        typer.echo("ERROR: must pass --dry-run or --apply", err=True)
        raise typer.Exit(2)
    if dry_run and apply:
        typer.echo("ERROR: --dry-run and --apply are mutually exclusive", err=True)
        raise typer.Exit(2)
    path = manifest or Path("secrets-manifest.yaml")
    raw = yaml.safe_load(path.read_text())
    summary_pass = 0
    summary_gap = 0
    for entry in raw.get("secrets", []):
        name = entry["name"]
        consumers = entry.get("consumers", [])
        locs = _derive_locations_from_consumers(consumers, name=name)
        has_mac_sot = any(
            location.get("host") == "mac"
            and location.get("format") in {"rbw", "sops"}
            and location.get("role") == "source_of_truth"
            for location in locs
        )
        if has_mac_sot:
            summary_pass += 1
            for location in locs:
                bits = " ".join(
                    f"{k}={v}" for k, v in location.items() if v is not None
                )
                typer.echo(f"PASS {name}: {bits}")
            if apply:
                entry["locations"] = locs
        else:
            summary_gap += 1
            typer.echo(f"GAP  {name}: # TODO D4 backfill — needs Mac rbw/sops SoT")
            if apply:
                entry["locations"] = []
    typer.echo(f"\nsummary: PASS={summary_pass} GAP={summary_gap}")
    if apply:
        path.write_text(yaml.safe_dump(raw, sort_keys=False, default_flow_style=False))


def _load_extra_allowlist(repo_root: Path) -> list[str]:
    """Operator-extensible allowlist read from
    docs/security/env-coverage-allowlist.txt. One token per line; blank
    lines + `#` comments ignored.
    """
    p = repo_root / "docs" / "security" / "env-coverage-allowlist.txt"
    if not p.exists():
        return []
    out: list[str] = []
    for line in p.read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        out.append(s)
    return out


@audit_app.command("consumers")
def cmd_audit_consumers(
    manifest: Optional[Path] = typer.Option(None, "--manifest"),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON output"),
    skip_probes: bool = typer.Option(False, "--no-probe", help="Skip ssh_env liveness probes (coverage only)"),
    no_unmanaged: bool = typer.Option(
        False, "--no-unmanaged",
        help="Skip reverse coverage (env vars in code not in manifest)",
    ),
):
    """PAN-421: pre-rotation audit of consumers.

    Three checks (all default on):

      - ssh_env liveness probes (.240 dreamfyre auto-skipped)
      - orphan_consumer — manifest references env var not used in repo
      - unmanaged_env_var — repo references secret-shaped env var with
        NO consumer in manifest (allowlist-filtered)

    Use --no-probe to skip SSH (CI-safe). --no-unmanaged drops reverse
    coverage for orphan-only runs.
    """
    import json as _json
    from secret_rotator.audit_consumers import (
        audit_coverage,
        audit_ssh_env_consumers,
    )

    src = manifest or find_manifest_path()
    data = yaml.safe_load(src.read_text())
    repo_root = src.parent
    extra_allow = _load_extra_allowlist(repo_root)

    probes = [] if skip_probes else audit_ssh_env_consumers(data)
    if no_unmanaged:
        # orphan-only direction
        from secret_rotator.audit_consumers import audit_coverage as _ac
        # call with only orphans by skipping the unmanaged extension
        findings = [f for f in _ac(data, repo_root, extra_allowlist=extra_allow) if f.kind == "orphan_consumer"]
    else:
        findings = audit_coverage(data, repo_root, extra_allowlist=extra_allow)

    orphans = [f for f in findings if f.kind == "orphan_consumer"]
    unmanaged = [f for f in findings if f.kind == "unmanaged_env_var"]

    if json_out:
        typer.echo(_json.dumps(
            {
                "probes": [
                    {
                        "secret": p.secret_name,
                        "host": p.host,
                        "env_path": p.env_path,
                        "status": p.status,
                        "detail": p.detail,
                    }
                    for p in probes
                ],
                "orphan_consumers": [
                    {"env_var": f.env_var, "owner": f.where} for f in orphans
                ],
                "unmanaged_env_vars": [
                    {"env_var": f.env_var, "locations": f.where} for f in unmanaged
                ],
                "summary": {
                    "probes_total": len(probes),
                    "orphan_total": len(orphans),
                    "unmanaged_total": len(unmanaged),
                },
            },
            indent=2,
        ))
        raise typer.Exit(0 if all(p.status in ("ok", "skipped:dreamfyre-portainer-only") for p in probes) and not findings else 1)

    bad_probes = [p for p in probes if p.status not in ("ok", "skipped:dreamfyre-portainer-only")]
    console.print(f"[bold]ssh_env probes:[/] {len(probes)} consumers, {len(bad_probes)} non-ok")
    for p in probes:
        sym = "[green]✓[/]" if p.status == "ok" else (
            "[yellow]⊘[/]" if p.status.startswith("skipped") else "[red]✗[/]"
        )
        console.print(f"  {sym} {p.secret_name} @ {p.host}:{p.env_path} — {p.status}{(' ' + p.detail) if p.detail else ''}")

    if orphans:
        console.print(f"\n[bold]orphan consumers:[/] {len(orphans)}")
        for f in orphans:
            console.print(f"  [yellow]?[/] {f.env_var}  (owner: {f.where})")
    else:
        console.print("\n[green]no orphan consumers detected[/]")

    if unmanaged:
        console.print(f"\n[bold]unmanaged env vars:[/] {len(unmanaged)}")
        for f in unmanaged:
            console.print(f"  [yellow]?[/] {f.env_var}  ({f.where})")
    elif not no_unmanaged:
        console.print("\n[green]no unmanaged env vars detected[/]")

    raise typer.Exit(0 if not bad_probes and not findings else 1)


@audit_app.command("regen-phonebook")
def cmd_audit_regen_phonebook(
    manifest: Optional[Path] = typer.Option(None, "--manifest"),
    out: Optional[Path] = typer.Option(None, "--out"),
):
    """Render docs/security/PHONEBOOK.md from manifest (value-free)."""
    src = find_manifest_path(manifest)
    # Anchor the output to the manifest's checkout, never to the invocation cwd.
    # The phonebook is a derived view *of this manifest*, so it belongs beside it
    # by construction. Anchoring to cwd meant that running this from any
    # subdirectory — `tools/rotator/`, say — created a stray
    # ./docs/security/PHONEBOOK.md tree under that subdirectory and left the real
    # phonebook stale, with a cheerful "wrote ..." to say nothing was fixed.
    dst = Path(out) if out else src.parent / "docs" / "security" / "PHONEBOOK.md"
    data = yaml.safe_load(src.read_text())
    secrets = data.get("secrets", []) or []

    by_class: dict[str, list[dict]] = {}
    for s in secrets:
        cls = s.get("classification", "api")
        by_class.setdefault(cls, []).append(s)

    lines = ["# PHONEBOOK — derived view of secrets-manifest.yaml", ""]
    lines.append("> AUTO-GENERATED by `secret-rotate audit regen-phonebook`. Do not edit by hand.")
    lines.append("> Edit `secrets-manifest.yaml` then re-run regen (or let engine-done callback do it).")
    lines.append("")
    for cls in sorted(by_class.keys()):
        lines.append(f"## {cls}")
        lines.append("")
        lines.append("| Name | Last rotated | Locations | Docs |")
        lines.append("|---|---|---|---|")
        for s in by_class[cls]:
            name = s["name"]
            last = s.get("last_rotated") or "—"
            locs = s.get("locations") or []
            loc_str = "<br>".join(
                f"`host={location.get('host')} format={location.get('format')} "
                f"role={location.get('role')}`"
                for location in locs
            ) or "_(none)_"
            doc = s.get("consumers_doc") or "—"
            lines.append(f"| `{name}` | {last} | {loc_str} | {doc} |")
        lines.append("")

    rendered = "\n".join(lines).rstrip() + "\n"

    # Value-free post-filter — the last line of defence keeping PHONEBOOK.md
    # free of credential material. Fails CLOSED by design: the previous
    # `except ImportError: pass` silently dropped the guarantee whenever the
    # module was missing, i.e. exactly when it mattered most. Both CI
    # (pip install -e tools/phonebook) and the dev env install it editable.
    rendered = _load_redact()(rendered)

    tmp = dst.with_suffix(dst.suffix + ".tmp")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(rendered)
    import os
    os.replace(tmp, dst)
    typer.echo(f"wrote {dst}")


@audit_app.command("blast-radius")
def cmd_audit_blast_radius(
    name: str = typer.Argument(..., help="Secret name (must match manifest entry)"),
    manifest: Optional[Path] = typer.Option(None, "--manifest"),
    typesafe: bool = typer.Option(
        False, "--typesafe",
        help="Request the (opt-in) TypeSafe advisory judgment. Without it, report deterministic blockers only.",
    ),
):
    """Report-only blast-radius review of one secret's consumer inventory.

    Without --typesafe: prints deterministic blockers (no network, no TypeSafe).
    With --typesafe: additionally requests the advisory TypeSafe Choice — still
    live by default (disable with TYPESAFE_ROTATOR_BLAST_RADIUS=off), requiring TYPESAFE_API_KEY, still
    fail-closed, still advisory. NEVER rotates, mints, aborts, or mutates.
    """
    import os as _os

    from secret_rotator.typesafe_blast_radius import (
        MODE_ENV,
        deterministic_blockers,
        review,
    )

    m = load_manifest(manifest)
    secret = m.by_name(name)
    if secret is None:
        console.print(f"[red]Not found:[/red] {name}")
        console.print(f"Available: {', '.join(sorted(x.name for x in m.secrets))}")
        raise typer.Exit(1)

    blockers = deterministic_blockers(secret)
    console.print(f"[bold cyan]{name}[/bold cyan] — blast-radius review (report-only)")
    console.print(f"  provider kind:    {secret.provider.kind}")
    console.print(f"  consumers:        {len(secret.consumers)} ({', '.join(sorted({c.kind for c in secret.consumers})) or 'none'})")
    console.print(f"  verifiers:        {sum(1 for c in secret.consumers if c.verify)}")
    if blockers:
        console.print(f"  [yellow]deterministic blockers:[/] {', '.join(blockers)}")
    else:
        console.print("  [green]no deterministic blockers[/]")

    if not typesafe:
        console.print("[dim](deterministic-only — pass --typesafe for the advisory judgment)[/dim]")
        raise typer.Exit(0)

    # Never read or echo the key; only report its presence state.
    if _os.getenv(MODE_ENV, "").lower() != "live":
        console.print("[yellow]TypeSafe disabled[/] — TYPESAFE_ROTATOR_BLAST_RADIUS=off.")
        raise typer.Exit(0)
    if not _os.getenv("TYPESAFE_API_KEY", ""):
        console.print("[red]TYPESAFE_API_KEY not set[/] — refusing to send an unauthenticated request.")
        raise typer.Exit(1)

    result = review(secret)
    color = {"ok": "green"}.get(result.status, "yellow")
    console.print(f"  typesafe status:  [{color}]{result.status}[/]")
    if result.status == "ok":
        console.print(f"  advisory choice:  {result.choice} (confidence {result.confidence:.2f})")
    else:
        console.print(f"  advisory choice:  {result.choice} (fallback: {result.status})")
    console.print("[dim](advisory only — this result cannot authorize or trigger a rotation)[/dim]")
    # Exit 1 on a blocked advisory so schedulers notice, without any mutation.
    raise typer.Exit(1 if result.choice == "blocked" else 0)


@audit_app.command("first-mint")
def cmd_audit_first_mint(
    manifest: Optional[Path] = typer.Option(None, "--manifest"),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON output"),
    probe_vault: bool = typer.Option(
        True, "--probe/--no-probe",
        help="Probe vault for each candidate's vw_item_name (default on)",
    ),
):
    """Identify manifest entries waiting for first-mint (PAN-finding-7).

    Criteria per entry:
      - last_rotated is null (never rotated), AND
      - at least one vw_entry consumer with vw_item_name set, AND
      - (when --probe) that vw_item_name is absent from the live vault.

    Use this after adding a new manifest entry to find ones declared but
    never minted. Exit 0 if no candidates need a first-mint; 1 otherwise.
    """
    import json as _json
    import os as _os
    import subprocess as _sp

    src = manifest or find_manifest_path()
    data = yaml.safe_load(src.read_text())
    secrets = data.get("secrets", []) or []

    # Step 1: filter to last_rotated:null entries with a vw_entry consumer
    candidates = []
    for s in secrets:
        if s.get("last_rotated") is not None:
            continue
        cons = s.get("consumers") or []
        vw_items = [
            c.get("vw_item_name")
            for c in cons
            if c.get("kind") == "vw_entry" and c.get("vw_item_name")
        ]
        if not vw_items:
            continue
        candidates.append({
            "name": s.get("name"),
            "vw_items": vw_items,
            "classification": s.get("classification", "api"),
        })

    # Step 2: snapshot vault contents (single `rbw list`)
    vault_present: set[str] = set()
    probe_error: Optional[str] = None
    if probe_vault and candidates:
        from secret_rotator.consumers.vw_entry import VwEntryConsumer
        bin_name = _os.environ.get("ROTATOR_VW_BIN") or VwEntryConsumer._pick_binary()
        if bin_name is None:
            probe_error = "no rbw/bw on PATH"
        else:
            env = _os.environ.copy()
            env["EDITOR"] = "cp /dev/stdin"
            try:
                r = _sp.run(
                    [bin_name, "list"],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                if r.returncode != 0:
                    probe_error = f"rbw list exit {r.returncode}"
                else:
                    vault_present = {ln.strip() for ln in r.stdout.splitlines() if ln.strip()}
            except _sp.TimeoutExpired:
                probe_error = "rbw list timed out"

    # Step 3: classify each candidate
    out = []
    for c in candidates:
        if probe_vault and probe_error is None:
            missing = [v for v in c["vw_items"] if v not in vault_present]
        else:
            missing = list(c["vw_items"])  # treat all as unverified
        out.append({**c, "missing_vault_items": missing, "needs_first_mint": bool(missing)})

    needs = [o for o in out if o["needs_first_mint"]]

    if json_out:
        typer.echo(_json.dumps(
            {
                "candidates": out,
                "probe_error": probe_error,
                "summary": {
                    "total_null_rotated": len(out),
                    "needs_first_mint": len(needs),
                    "probed": bool(probe_vault and probe_error is None),
                },
            },
            indent=2,
        ))
        raise typer.Exit(0 if not needs else 1)

    if probe_error:
        console.print(f"[yellow]vault probe degraded:[/] {probe_error} — reporting all null-rotated as unverified")
    if not needs:
        console.print(f"[green]no first-mint candidates[/] ({len(out)} null-rotated entries verified present in vault)")
        raise typer.Exit(0)
    console.print(f"[bold]first-mint candidates:[/] {len(needs)}")
    for o in needs:
        console.print(f"  [yellow]✗[/] [bold]{o['name']}[/] ({o['classification']})")
        for v in o["missing_vault_items"]:
            console.print(f"      vault item missing: vw://{v}")
    raise typer.Exit(1)


@app.command("drift-check")
def cmd_drift_check(
    name: Optional[str] = typer.Argument(
        None, help="Restrict to one secret name (default: every gitlab-ci-var consumer)."
    ),
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON output"),
):
    """Read-only drift detector (PAN-1147): GitLab CI var value vs rbw SoT.

    For every `gitlab-ci-var` consumer whose verify.kind is
    `gitlab-var-drift`, GET the stored variable and hash-compare it against
    the vault SoT (or the newer of them). Never writes to GitLab; never
    prints any value. Exit 0 = no drift; 1 = drift/unreadable/error;
    2 = the named secret has no drift target.
    """
    import json as _json
    from secret_rotator.verifiers import get_verifier

    src = manifest or find_manifest_path()
    m = load_manifest(src)

    targets: list[tuple[str, "Secret"]] = []
    if name:
        secret = m.by_name(name)
        if secret is None:
            console.print(f"[red]Not found:[/red] {name}")
            raise typer.Exit(2)
        drift_consumers = [
            c for c in secret.consumers
            if c.kind == "gitlab-ci-var" and c.verify and c.verify.kind == "gitlab-var-drift"
        ]
        if not drift_consumers:
            console.print(
                f"[yellow]no gitlab-var-drift verify block on gitlab-ci-var consumer(s) "
                f"of '{name}' — nothing to check[/]"
            )
            raise typer.Exit(2)
        targets = [(name, c) for c in drift_consumers]
    else:
        for s in m.secrets:
            for c in s.consumers:
                if c.kind == "gitlab-ci-var" and c.verify and c.verify.kind == "gitlab-var-drift":
                    targets.append((s.name, c))

    verifier = get_verifier("gitlab-var-drift")
    rows = []
    n_ok = n_bad = 0
    for secret_name, c in targets:
        status, detail = verifier.check(c.verify, None)
        ok = status == "ok"
        rows.append({"secret": secret_name, "var": c.gitlab_var_key, "status": status, "detail": detail})
        n_ok += ok
        n_bad += not ok
        sym = "[green]✓[/]" if ok else "[red]✗[/]"
        console.print(f"  {sym} {secret_name} → gitlab:{c.gitlab_project_id}/{c.gitlab_var_key} — {status}{(' (' + detail + ')') if detail else ''}")

    summary = {"checked": len(rows), "ok": n_ok, "strict_targets": len(rows), "bad": n_bad, "results": rows}
    if json_out:
        # machine-readable: status codes only, never values
        for r in summary["results"]:
            r.pop("var", None)
        typer.echo(_json.dumps(summary, indent=2))
        raise typer.Exit(0 if n_bad == 0 else 1)
    if not rows:
        console.print("[green]no gitlab-var-drift targets in manifest[/]")
        raise typer.Exit(0)
    console.print(f"[bold]drift-check:[/] {len(rows)} var(s), {n_ok} ok, {n_bad} fail")
    raise typer.Exit(0 if n_bad == 0 else 1)


#: Highest `schema_version` this rotator understands. Note this is the CEILING,
#: not schema.py's model default (which is 1): a manifest at >=2 turns the
#: source-of-truth invariant from a warning into a hard error (schema.py), so an
#: older default is not the same thing as the version we expect to be reading.
MAX_KNOWN_SCHEMA_VERSION = 2


@app.command("schema-version")
def cmd_schema_version(
    manifest: Optional[Path] = typer.Option(None, "--manifest", help="Path to secrets-manifest.yaml"),
):
    """Report the manifest's declared schema version and check it is supported.

    This used to print a hardcoded `1` from an f-string with no placeholder,
    never open the manifest, and exit 0 unconditionally — so it reported a
    version the repo does not use (the live manifest declares 2) and could not
    fail, which made it look like a validation step while checking nothing. It
    now reads the manifest, prints what is actually declared, and fails when the
    manifest is newer than this rotator understands.
    """
    from secret_rotator.state import scrub_text

    path = manifest or find_manifest_path()
    try:
        declared = load_manifest(path).schema_version
    except FileNotFoundError:
        console.print(f"[red]Manifest not found:[/red] {path}")
        raise typer.Exit(2)
    except Exception as e:  # noqa: BLE001 — surface pydantic/yaml failures, scrubbed
        # Includes the v>=2 source-of-truth invariant failing, which means the
        # manifest IS too new-shaped (or genuinely invalid) for this rotator.
        console.print(f"[red]Manifest failed validation:[/red] {scrub_text(str(e))}")
        raise typer.Exit(2)

    sot = "active (hard error on non-canary entries without a Mac SoT)" if declared >= 2 else \
          "advisory (warns only)"
    console.print(f"Manifest: {path}")
    console.print(f"Manifest schema version: {declared}")
    console.print(f"Max supported by this rotator: {MAX_KNOWN_SCHEMA_VERSION}")
    console.print(f"Source-of-truth invariant: {sot}")
    console.print(f"Rotator package version: {__import__('secret_rotator').__version__}")

    if declared > MAX_KNOWN_SCHEMA_VERSION:
        console.print(
            f"[red]FAIL:[/red] manifest declares schema_version={declared}, newer than "
            f"the {MAX_KNOWN_SCHEMA_VERSION} this rotator implements. Invariants it does "
            "not know about are not being enforced — upgrade the rotator."
        )
        raise typer.Exit(4)


def _state_dir_for(manifest_path: Path) -> Path:
    return manifest_path.parent / "tools" / "rotator" / ".state"


@app.command("rotate")
def cmd_rotate(
    name: str = typer.Argument(..., help="Secret name (must match manifest entry)"),
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview only — no consumer writes"),
    resume: bool = typer.Option(False, "--resume", help="Pick up an in-flight rotation"),
    if_due: bool = typer.Option(False, "--if-due", help="Skip cleanly if secret is not overdue/never"),
):
    """Drive a rotation through the state machine."""
    import logging

    from secret_rotator.engine import EngineError, RotationEngine
    from secret_rotator.providers import SUPPORTED_PROVIDER_KINDS
    from secret_rotator.state import LockAcquireError, scrub_text, secret_lock

    logging.basicConfig(level=logging.INFO, format="%(message)s")

    manifest_path = _resolve_manifest(manifest)
    m = load_manifest(manifest_path)
    state_dir = _state_dir_for(manifest_path)

    secret = m.by_name(name)
    if secret is None:
        console.print(f"[red]Not found:[/red] {name}")
        raise typer.Exit(1)

    if secret.provider.kind not in SUPPORTED_PROVIDER_KINDS:
        console.print(
            f"[red]Provider kind '{secret.provider.kind}' not yet supported. "
            f"Supported: {sorted(SUPPORTED_PROVIDER_KINDS)}.[/red]"
        )
        raise typer.Exit(2)

    engine = RotationEngine(m, manifest_path, state_dir, dry_run=dry_run)

    try:
        with secret_lock(state_dir, name):
            state = engine.rotate(name, resume=resume, if_due=if_due)
    except LockAcquireError as e:
        console.print(f"[yellow]{e}[/yellow]")
        raise typer.Exit(3)
    except EngineError as e:
        console.print(f"[red]Rotation failed: {scrub_text(str(e))}[/red]")
        raise typer.Exit(4)

    final = "[green]done[/green]" if state.step == "done" else f"[yellow]{state.step}[/yellow]"
    mode = "[dim](dry-run)[/dim]" if dry_run else ""
    console.print(f"\n[bold]{name}[/bold] → {final} {mode}")
    for cr in state.consumer_results:
        console.print(f"  consumer {cr.kind}:{cr.target} → {cr.status}")
    for vr in state.verify_results:
        console.print(f"  verify {vr.kind} → {vr.status}")


@app.command("mint")
def cmd_mint(
    name: str = typer.Argument(..., help="Secret name (must be a generate-kind manifest entry)"),
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview only — no generation, no writes"),
    force: bool = typer.Option(False, "--force", help="Re-mint even if the vault item already exists (OVERWRITES)"),
):
    """Mint a NET-NEW secret via `rbw generate` then distribute (PAN-896).

    Mint vs rotate: mint is an *idempotency-guarded first generation*. If the
    target vault item already exists, mint is a no-op (re-runnable, reproducible)
    unless --force. Under the hood it drives the same engine pipeline as rotate
    with the `generate` provider, so consumers + verify + manifest-stamp all run.

    Provider must be kind=generate with a generate_recipe. SaaS-issued secrets
    (sk-/glpat-/ptr-/...) are NOT mintable — capture them via ManualProvider.
    """
    import logging

    from secret_rotator.engine import EngineError, RotationEngine
    from secret_rotator.providers.generate import vault_item_state
    from secret_rotator.state import LockAcquireError, scrub_text, secret_lock

    logging.basicConfig(level=logging.INFO, format="%(message)s")

    manifest_path = manifest or find_manifest_path()
    m = load_manifest(manifest_path)
    state_dir = _state_dir_for(manifest_path)

    secret = m.by_name(name)
    if secret is None:
        console.print(f"[red]Not found:[/red] {name}")
        raise typer.Exit(1)

    if secret.provider.kind != "generate":
        console.print(
            f"[red]mint is for generate-kind secrets only[/red] "
            f"(got kind={secret.provider.kind!r}). "
            f"SaaS-issued secrets are captured via `rotate` + ManualProvider."
        )
        raise typer.Exit(2)

    # Mint must land somewhere canonical — require a vw_entry consumer.
    vw_items = [c.vw_item_name for c in secret.consumers if c.kind == "vw_entry" and c.vw_item_name]
    if not vw_items:
        console.print(
            f"[red]{name} has no vw_entry consumer[/red] — mint needs a vault item "
            f"to store the generated value. Add a vw_entry consumer to the manifest."
        )
        raise typer.Exit(2)
    vault_item = vw_items[0]

    # Idempotency guard — FAIL CLOSED. Three-state names-only probe (never
    # `rbw get`). 'present' → no-op; 'unknown' → ABORT (can't confirm absence,
    # minting could overwrite a live secret — the PAN-896 incident); only an
    # affirmative 'absent' proceeds to mint.
    if not dry_run and not force:
        state_probe = vault_item_state(vault_item)
        if state_probe == "present":
            console.print(
                f"[green]{name} already minted[/green] — vault item "
                f"'{vault_item}' exists. No-op. Pass --force to re-mint (OVERWRITES)."
            )
            return
        if state_probe == "unknown":
            console.print(
                f"[red]Refusing to mint {name}[/red] — cannot confirm whether vault "
                f"item '{vault_item}' already exists (rbw unavailable or `rbw list` "
                f"failed). A mint that can't verify absence could overwrite a live "
                f"secret. Fix rbw access, or pass --force to override deliberately."
            )
            raise typer.Exit(5)

    engine = RotationEngine(m, manifest_path, state_dir, dry_run=dry_run)

    try:
        with secret_lock(state_dir, name):
            state = engine.rotate(name, resume=False)
    except LockAcquireError as e:
        console.print(f"[yellow]{e}[/yellow]")
        raise typer.Exit(3)
    except EngineError as e:
        console.print(f"[red]Mint failed: {scrub_text(str(e))}[/red]")
        raise typer.Exit(4)

    final = "[green]minted[/green]" if state.step == "done" else f"[yellow]{state.step}[/yellow]"
    mode = "[dim](dry-run)[/dim]" if dry_run else ""
    console.print(f"\n[bold]{name}[/bold] → {final} {mode}")
    for cr in state.consumer_results:
        console.print(f"  consumer {cr.kind}:{cr.target} → {cr.status}")
    for vr in state.verify_results:
        console.print(f"  verify {vr.kind} → {vr.status}")


@app.command("abort")
def cmd_abort(
    name: str = typer.Argument(..., help="Secret name"),
    manifest: Optional[Path] = typer.Option(None),
):
    """Mark an in-flight rotation as aborted (state file → step=aborted)."""
    from secret_rotator.engine import EngineError, RotationEngine

    manifest_path = manifest or find_manifest_path()
    m = load_manifest(manifest_path)
    state_dir = _state_dir_for(manifest_path)
    engine = RotationEngine(m, manifest_path, state_dir)

    try:
        prev_step, state = engine.abort(name)
    except EngineError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)

    console.print(f"[yellow]{name} → aborted[/yellow] (was step={prev_step})")


@app.command("rotate-due")
def cmd_rotate_due(
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    auto: bool = typer.Option(False, "--auto", help="Actually rotate (default: dry-run plan only)"),
    include_manual: bool = typer.Option(
        False,
        "--include-manual",
        help="Also rotate manual/operator-gated kinds (default: skip)",
    ),
    limit: Optional[int] = typer.Option(None, "--limit", help="Cap rotations per run"),
    batch_mr: bool = typer.Option(False, "--batch-mr", help="Commit all rotated metadata in one consolidated branch/MR"),
):
    """Rotate every secret currently `overdue` per its cadence (PAN-498 Phase 7 #5).

    Without `--auto` prints a plan only. Skips operator-gated provider kinds
    (manual/saas-* listed in MANUAL_PROVIDER_KINDS) unless `--include-manual`
    set. Continues on per-secret failure; emits a JSON summary line at end so
    launchd / cron can grep for it. Exits 0 when all eligible rotations
    succeed (or none due); exits 1 on any failure.
    """
    import json

    from secret_rotator.engine import EngineError, RotationEngine
    from secret_rotator.providers import AUTO_CAPABLE_PROVIDER_KINDS, MANUAL_PROVIDER_KINDS
    from secret_rotator.state import LockAcquireError, load_state, scrub_text, secret_lock

    AUTO_CAPABLE = AUTO_CAPABLE_PROVIDER_KINDS

    manifest_path = _resolve_manifest(manifest)
    m = load_manifest(manifest_path)
    state_dir = _state_dir_for(manifest_path)
    today = date.today()

    overdue = m.by_status("overdue", today)

    if not overdue:
        console.print("[green]No overdue secrets.[/green]")
        print(json.dumps({
            "event": "rotate_due_summary",
            "ts": today.isoformat(),
            "due": 0,
            "rotated": 0,
            "skipped": 0,
            "failed": 0,
            "auto": auto,
        }))
        return

    plan: list[tuple[Secret, str]] = []
    for s in overdue:
        kind = s.provider.kind
        if kind in AUTO_CAPABLE:
            verdict = "auto"
        elif kind in MANUAL_PROVIDER_KINDS:
            verdict = "auto" if include_manual else "operator-gated"
        else:
            verdict = "unsupported"
        # PAN-901: a secret with an omada_password consumer pushes to a live
        # network controller where a half-rotation can lock out the account —
        # NEVER auto-rotate it, regardless of provider kind, until one supervised
        # live rotation has proven the write path. Operator-gated, period.
        if any(c.kind == "omada_password" for c in s.consumers):
            verdict = "operator-gated (omada live)"
        if any(c.kind == "ssh_docker_login" for c in s.consumers):
            verdict = "operator-gated (docker auth live)"
        existing = load_state(state_dir, s.name)
        if existing and existing.step not in {"done", "aborted"}:
            verdict = "in-flight (resume manually)"
        plan.append((s, verdict))

    if limit is not None:
        capped: list[tuple[Secret, str]] = []
        n_auto = 0
        for s, v in plan:
            if v == "auto" and n_auto >= limit:
                capped.append((s, "skipped (limit)"))
            else:
                capped.append((s, v))
                if v == "auto":
                    n_auto += 1
        plan = capped

    table = Table(title=f"Overdue secrets · today={today.isoformat()}")
    table.add_column("name", style="bold")
    table.add_column("kind")
    table.add_column("days overdue", justify="right")
    table.add_column("verdict")
    for s, v in plan:
        days_over = -(s.days_until_due(today) or 0)
        verdict_color = "green" if v == "auto" else "yellow"
        table.add_row(
            s.name,
            s.provider.kind,
            str(days_over),
            f"[{verdict_color}]{v}[/{verdict_color}]",
        )
    console.print(table)

    if not auto:
        console.print("\n[dim](dry-run — pass --auto to rotate)[/dim]")
        print(json.dumps({
            "event": "rotate_due_summary",
            "ts": today.isoformat(),
            "due": len(plan),
            "rotated": 0,
            "skipped": sum(1 for _, v in plan if v != "auto"),
            "failed": 0,
            "auto": False,
        }))
        return

    rotated = 0
    skipped = 0
    failed = 0
    results: list[dict] = []

    for s, v in plan:
        if v != "auto":
            skipped += 1
            results.append({"name": s.name, "kind": s.provider.kind, "verdict": v, "outcome": "skipped"})
            continue

        try:
            engine = RotationEngine(m, manifest_path, state_dir, dry_run=False, no_git=batch_mr)
            with secret_lock(state_dir, s.name):
                state = engine.rotate(s.name, resume=False, if_due=True)
            outcome = "rotated" if state.step == "done" else f"incomplete:{state.step}"
            if state.step == "done":
                rotated += 1
            else:
                failed += 1
            results.append({"name": s.name, "kind": s.provider.kind, "outcome": outcome})
            console.print(f"  [green]✓[/green] {s.name} → {state.step}")
        except LockAcquireError as e:
            skipped += 1
            results.append({"name": s.name, "kind": s.provider.kind, "outcome": "skipped:locked", "error": scrub_text(str(e))})
            console.print(f"  [yellow]⊘[/yellow] {s.name} → locked")
        except EngineError as e:
            failed += 1
            results.append({"name": s.name, "kind": s.provider.kind, "outcome": "failed", "error": scrub_text(str(e))})
            console.print(f"  [red]✗[/red] {s.name} → {scrub_text(str(e))}")
        except Exception as e:  # noqa: BLE001 — keep batch alive
            failed += 1
            results.append({"name": s.name, "kind": s.provider.kind, "outcome": "error", "error": scrub_text(repr(e))})
            console.print(f"  [red]✗[/red] {s.name} → {scrub_text(repr(e))}")

    summary = {
        "event": "rotate_due_summary",
        "ts": today.isoformat(),
        "due": len(plan),
        "rotated": rotated,
        "skipped": skipped,
        "failed": failed,
        "auto": True,
        "results": results,
    }
    print(json.dumps(summary))

    if batch_mr and rotated:
        from secret_rotator.gitflow import commit_credential_docs
        repo_root = manifest_path.parent
        paths = [manifest_path]
        pb_doc = repo_root / "docs" / "security" / "PHONEBOOK.md"
        if pb_doc.exists():
            paths.append(pb_doc)
        try:
            commit_credential_docs(repo_root, paths, f"batch-{rotated}", dry_run=False)
        except Exception as exc:  # noqa: BLE001 — rotation already succeeded
            console.print(f"[yellow]batch-mr commit skipped: {exc.__class__.__name__}[/yellow]")

    if failed:
        raise typer.Exit(1)


@app.command("capture")
def cmd_capture(
    name: str = typer.Argument(..., help="Vaultwarden item name to capture"),
    terminal: bool = typer.Option(False, "--terminal", "-t", help="Force terminal prompt mode"),
):
    """Capture a secret into Vaultwarden via stdin (replaces legacy pin/vw-add)."""
    from secret_rotator.runner import capture_secret

    rc = capture_secret(name, terminal=terminal)
    if rc != 0:
        raise typer.Exit(rc)


@app.command("plan-due")
def cmd_plan_due(
    for_host: str = typer.Option(..., "--for-host", help="Target host slug (e.g. pi5, mac)"),
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON"),
):
    """Partition due secrets into safe, defer_by_design, and preflight_broken for a host."""
    import json
    from leakguard.redact import redact
    from secret_rotator.runner import plan_due_for_host

    m = load_manifest(_resolve_manifest(manifest))
    items = plan_due_for_host(m, for_host)
    if json_out:
        payload = {
            "schema_version": 1,
            "ok": True,
            "exit_code": 0,
            "data": {
                "for_host": for_host,
                "items": [
                    {
                        "name": it.name,
                        "bucket": it.bucket,
                        "reason": it.reason,
                        "blocking_host": it.blocking_host,
                    }
                    for it in items
                ],
            },
            "warnings": [],
        }
        print(redact(json.dumps(payload, indent=2)))
        return
    if not items:
        console.print(f"[green]No due secrets for host={for_host}.[/green]")
        return
    for it in items:
        console.print(f"  {it.bucket:<17} {it.name}  ({it.reason})")


@app.command("verify")
def cmd_verify(
    name: Optional[str] = typer.Argument(None, help="Secret name (omit to verify all configured verifiers)"),
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON"),
):
    """Run read-only live verifiers without rotating."""
    import json
    from leakguard.redact import redact
    from secret_rotator.runner import verify_secrets

    manifest_path = _resolve_manifest(manifest)
    m = load_manifest(manifest_path)
    try:
        results = verify_secrets(m, name=name, repo_root=manifest_path.parent)
    except KeyError:
        console.print(f"[red]Not found:[/red] {name}")
        raise typer.Exit(1)
    ok = all(r["status"] != "fail" for r in results)
    if json_out:
        print(redact(json.dumps({"schema_version": 1, "ok": ok, "exit_code": 0 if ok else 1, "data": {"results": results}, "warnings": []}, indent=2)))
    else:
        for r in results:
            console.print(f"  {r['secret']} [{r['verifier']}] → {r['status']}")
    if not ok:
        raise typer.Exit(1)


@runner_app.command("tick")
def cmd_runner_tick(
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    config: Optional[Path] = typer.Option(None, "--config", help="Path to runner.toml"),
    for_host: Optional[str] = typer.Option(None, "--for-host", help="Override local host slug"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Plan only without rotating or stamping"),
):
    """Run one unattended rotation tick (replaces legacy bash runner scripts)."""
    import json
    from leakguard.redact import redact
    from secret_rotator.runner import runner_tick

    res = runner_tick(manifest, config_path=config, for_host=for_host, dry_run=dry_run)
    print(redact(json.dumps(res, indent=2)))
    if not res.get("ok", False):
        raise typer.Exit(1)


@app.command("watchdog")
def cmd_watchdog(
    manifest: Optional[Path] = typer.Option(None, help="Path to secrets-manifest.yaml"),
    config: Optional[Path] = typer.Option(None, "--config", help="Path to runner.toml"),
    max_heartbeat_hours: float = typer.Option(24.0, "--max-heartbeat-hours"),
):
    """Check runner heartbeat freshness and overdue secrets."""
    import json
    from leakguard.redact import redact
    from secret_rotator.runner import watchdog_check

    res = watchdog_check(manifest, config_path=config, max_heartbeat_hours=max_heartbeat_hours)
    print(redact(json.dumps(res, indent=2)))
    if not res.get("ok", False):
        raise typer.Exit(1)


@service_app.command("install")
def cmd_service_install(
    config: Optional[Path] = typer.Option(None, "--config", help="Path to runner.toml"),
    manifest: Optional[Path] = typer.Option(None, "--manifest", help="Path to secrets-manifest.yaml"),
    interval_sec: int = typer.Option(3600, "--interval-sec"),
    calendar_hour: Optional[int] = typer.Option(None, "--calendar-hour", help="Daily hour (0-23) instead of interval"),
    calendar_minute: int = typer.Option(0, "--calendar-minute", help="Daily minute (0-59)"),
    activate: bool = typer.Option(True, "--activate/--no-activate", help="Enable and start service immediately"),
):
    """Install native launchd (macOS) or systemd --user (Linux/WSL2) timer."""
    import json
    from secret_rotator.runner import service_manage

    res = service_manage(
        "install",
        config_path=config,
        manifest_path=manifest,
        interval_sec=interval_sec,
        calendar_hour=calendar_hour,
        calendar_minute=calendar_minute,
        activate=activate,
    )
    print(json.dumps(res, indent=2))


@service_app.command("status")
def cmd_service_status():
    """Check native OS service installation status."""
    import json
    from secret_rotator.runner import service_manage

    print(json.dumps(service_manage("status"), indent=2))


@service_app.command("uninstall")
def cmd_service_uninstall(
    activate: bool = typer.Option(True, "--activate/--no-activate", help="Disable running service before removing unit"),
):
    """Remove native OS service unit."""
    import json
    from secret_rotator.runner import service_manage

    print(json.dumps(service_manage("uninstall", activate=activate), indent=2))


if __name__ == "__main__":
    app()
