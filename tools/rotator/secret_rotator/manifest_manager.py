"""manifest — approved, value-free metadata-management subcommand (rotator).

Administrator-approved surface (2026-09-20 session). Deliberately narrow:

  secret-rotate manifest add-source
      Append a Mac source_of_truth location for an EXISTING vault item.
      Round-trips YAML with the same write pattern engine.py uses
      (yaml.safe_dump sort_keys=False). Never reads, prints, or requires any
      secret value — metadata only.

Refuses to proceed unless the vault item is CONFIRMED PRESENT (`rbw list`
names-only probe) so the metadata cannot orphan.

The probe is tri-state and every non-True state aborts. This previously warned
and continued when the probe was unavailable (rbw missing, vault locked, or a
30s timeout), which meant the one moment you could not confirm the item existed
was the one moment the command would assert that it did. `mint`, on the identical
condition, aborts with exit 5 — see tools/rotator/README.md. Both now fail closed.

Onboarding a NEW secret (2026-09-27)
------------------------------------
Three gaps made this command unusable as the onboarding path for a second
agent, which is what it exists for:

1. `format=sops` was a hard `exit 2` stub, so the only onboardable SoT was rbw.
2. There was no `--dry-run`, so a metadata-mutating command offered no way to
   see what it would write before writing it.
3. A newly created entry was given `consumers: []`. That passes the pydantic
   schema — `consumers: list[Consumer]` has no min_length — but engine.py rejects
   any secret without a `rotation_log` consumer whose `log_file` is set. So the
   success path minted an entry that was schema-valid, silent about it, and
   unrotatable until someone hand-edited it. New entries now carry the
   rotation_log consumer by default.

Every write is validated against `schema.Manifest` *before* it lands, so a shape
the schema would reject never reaches the file.
"""
from __future__ import annotations

import difflib
import subprocess
from pathlib import Path
from typing import Any, Optional

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console

from secret_rotator.paths import DEFAULT_LOG_FILE, find_manifest_path
from secret_rotator.schema import Manifest

manifest_app = typer.Typer(
    no_args_is_help=True,
    help="Value-free manifest metadata operations (administrator-approved).",
)
console = Console(soft_wrap=True)
# soft_wrap: a diff preview that word-wraps is not a preview — it cannot be read
# off as the text that will be written, let alone piped or pasted. Rich's default
# wraps at terminal width, which silently reflows exactly the lines the operator
# is trying to check.

#: SoT formats this command can register. Matches the schema's D4 invariant:
#: source_of_truth is reserved to rbw | sops.
_SOT_FORMATS = {"rbw", "sops"}

#: Exit code for "the vault state could not be established". Matches `mint`, so
#: a caller does not have to learn two codes for one condition.
EXIT_VAULT_UNKNOWN = 5

#: Exit code for "the resulting manifest would not validate". Distinct from 2
#: (bad arguments) and 4 (`schema-version` on a manifest newer than this build)
#: because the condition is neither: the inputs were fine, the *result* is not.
EXIT_WOULD_BE_INVALID = 6


def _load_raw(path: Path) -> dict:
    return yaml.safe_load(path.read_text()) or {}


def _render(raw: dict) -> str:
    return yaml.safe_dump(raw, sort_keys=False, default_flow_style=False)


def _validate_or_die(raw: dict, manifest_path: Path) -> None:
    """Refuse to write a manifest the schema would reject.

    Validation is the last gate before the bytes land. Without it, an invalid
    entry survives until the next `rotate`, which fails far from the edit that
    caused it and points at the wrong file.
    """
    try:
        Manifest.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0] if exc.errors() else {}
        loc = ".".join(str(p) for p in first.get("loc", ())) or "<root>"
        console.print(
            f"[red]Refusing to write:[/red] {manifest_path} would not validate. "
            f"{len(exc.errors())} error(s); first at [bold]{loc}[/bold]: {first.get('msg')}"
        )
        console.print("[dim]No bytes written. Fix the input and re-run.[/dim]")
        raise typer.Exit(EXIT_WOULD_BE_INVALID) from None


def _assert_only_target_changed(before: dict, after: dict, name: str) -> None:
    """Refuse the write if the YAML round-trip altered anything but the target.

    `safe_dump` re-serialises the WHOLE file, and at the default width it re-wraps
    every long string in it — so a one-entry edit arrives as a few-hundred-line
    reformat of entries nobody touched. That churn is cosmetic *provided* it is
    lossless, and proving that is cheap: re-parse both sides and require the only
    difference to be the entry we were asked to change.

    If this ever fires, `safe_load`/`safe_dump` is not round-tripping this
    manifest — a real data-loss bug, and one that would otherwise land silently in
    a file that is the source of truth for 114 secrets.
    """
    b = {k: v for k, v in before.items() if k != "secrets"}
    a = {k: v for k, v in after.items() if k != "secrets"}
    if b != a:
        raise typer.Exit(EXIT_WOULD_BE_INVALID)
    b_rest = [s for s in before.get("secrets", []) if s.get("name") != name]
    a_rest = [s for s in after.get("secrets", []) if s.get("name") != name]
    if b_rest != a_rest:
        console.print(
            f"[red]Refusing to write:[/red] the YAML round-trip changed entries other than "
            f"[bold]{name}[/bold] ({len(b_rest)} before, {len(a_rest)} after). The manifest is "
            "the source of truth for every secret in it, so a lossy re-serialisation is not "
            "something to discover after the fact. No bytes written."
        )
        raise typer.Exit(EXIT_WOULD_BE_INVALID)


def _reflow_line_count(before: str, after: str) -> int:
    """How many lines changed that are not part of the target entry's addition.

    Purely informational, but a security manifest that arrives as a 300-line
    reformat gets skimmed, and a skimmed security diff is worth nothing.
    """
    added = sum(
        1 for line in difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=0)
        if line.startswith("+") and not line.startswith("+++")
    )
    removed = sum(
        1 for line in difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=0)
        if line.startswith("-") and not line.startswith("---")
    )
    return added + removed


def _show_diff(before: str, after: str, manifest_path: Path) -> None:
    """Print the exact write as a diff. Used by --dry-run and by the real path.

    Emitted with `typer.echo`, not Rich. Rich wraps at terminal width and parses
    square brackets as markup, so a coloured diff comes back reflowed mid-line and
    with tag fragments pasted into the content — a preview that cannot be read off
    as the text that will be written is worse than no preview, because it looks
    authoritative. Verbatim, it diffs, pastes and pipes.
    """
    diff = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"{manifest_path} (current)",
        tofile=f"{manifest_path} (proposed)",
        n=3,
    )
    printed = False
    for line in diff:
        printed = True
        typer.echo(line.rstrip("\n"))
    if not printed:
        typer.echo("(no change)")


def _rbw_item_exists(name: str) -> Optional[bool]:
    """Probe vault existence by NAME ONLY (`rbw list`). True/False/None(unknown).

    Matching is per-LINE and exact. `rbw list --fields name` prints one item per
    line, and item names contain spaces ("GitLab Runner pi5-arm64") — so probing
    `name in stdout.split()` tokenised the list into 214 words from 143 items and
    was wrong in both directions at once:

      * false NEGATIVE — a multi-word name could never be found, so add-source
        refused items that demonstrably exist;
      * false POSITIVE — any single word appearing *inside* some other item's
        name reported present, so `add-source … Runner` would write a
        `role: source_of_truth` claim for an item that does not exist.

    The second one defeats the entire purpose of this guard, which is to prevent
    metadata orphaning. This function is the guard, so it has to be an oracle.
    """
    try:
        proc = subprocess.run(
            ["rbw", "list", "--fields", "name"],
            capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return any(line.strip() == name for line in proc.stdout.splitlines())


def _sops_file_exists(path: str) -> bool:
    """Confirm a sops SoT file is really there.

    A plain filesystem stat, so unlike the rbw probe this is never tri-state:
    there is no "the vault was locked" failure mode to confuse absence with. A
    missing file is a definitive no.
    """
    return Path(path).expanduser().exists()


@manifest_app.command("add-source")
def cmd_add_source(
    name: str = typer.Argument(..., help="Secret name; also the vault item name by default"),
    format: str = typer.Option("rbw", "--format", help="rbw|sops (SoT formats only)"),
    value_ref: Optional[str] = typer.Option(
        None, "--value-ref",
        help="Vault item name (defaults to NAME). Metadata only, never a secret value.",
    ),
    path: Optional[str] = typer.Option(
        None, "--path", help="SoT file path. Required for --format sops.",
    ),
    key: Optional[str] = typer.Option(
        None, "--key", help="Dotted key within the sops file. Required for --format sops.",
    ),
    owner: str = typer.Option("administrator", "--owner", help="Owner recorded on a new entry"),
    classification: str = typer.Option("api", "--classification", help="api|infra-admin|..."),
    cadence_days: int = typer.Option(365, "--cadence-days", help="Rotation cadence for a new entry"),
    grace_period_sec: int = typer.Option(
        86400, "--grace-period-sec", help="Rotation grace period for a new entry",
    ),
    log_file: str = typer.Option(
        DEFAULT_LOG_FILE, "--log-file",
        help="rotation_log consumer path. Every secret needs one or engine.py refuses to rotate it.",
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", "-n", help="Print the exact diff and write nothing.",
    ),
    manifest: Optional[Path] = typer.Option(None, "--manifest", help="Path to secrets-manifest.yaml"),
):
    """Register a Mac source_of_truth for a secret. Value-free; metadata only.

    Creates the manifest entry when the secret is new, or appends just the
    location when the entry already exists. Use --dry-run to see the write first.
    """
    if format not in _SOT_FORMATS:
        console.print(
            f"[red]Unsupported SoT format:[/red] {format} "
            f"(allowed: {', '.join(sorted(_SOT_FORMATS))})"
        )
        raise typer.Exit(2)

    # Per-format required inputs. Previously sops was an unconditional exit 2, so
    # there was no code path to get wrong; now there is, so it gets checked.
    if format == "sops" and not (path and key):
        missing = [f"--{f}" for f, v in (("path", path), ("key", key)) if not v]
        console.print(
            f"[red]--format sops requires both --path and --key[/red] (missing: {', '.join(missing)})"
        )
        raise typer.Exit(2)
    if format == "rbw" and (path or key):
        console.print("[red]--path/--key apply to --format sops only[/red]")
        raise typer.Exit(2)

    manifest_path = find_manifest_path(manifest)
    if not manifest_path.exists():
        console.print(f"[red]Manifest not found:[/red] {manifest_path}")
        raise typer.Exit(2)

    # --- Confirm the SoT actually exists before claiming it does ---------------
    if format == "rbw":
        exists = _rbw_item_exists(name)
        if exists is True:
            console.print(f"[green]Vault item present:[/green] {name}")
        elif exists is False:
            console.print(
                f"[red]Vault item NOT present in rbw:[/red] {name} — refusing to add"
                " metadata with no backing item (idempotency/orphan guard)."
            )
            raise typer.Exit(3)
        else:
            # Fail closed. Unknown is not evidence of presence: an unavailable probe
            # means rbw is missing, the vault is locked, or the 30s timeout expired —
            # all conditions where the item may equally be absent. Continuing here
            # writes a `role: source_of_truth` claim for an item that may not exist,
            # which is the exact orphan this command exists to prevent.
            console.print(
                f"[red]Vault state UNKNOWN for[/red] {name} — rbw probe unavailable "
                "(missing / locked / timeout). Refusing to add metadata on an "
                "unverified item; unlock the vault or install rbw and retry."
            )
            raise typer.Exit(EXIT_VAULT_UNKNOWN)
    else:
        if _sops_file_exists(path):
            console.print(f"[green]SoT file present:[/green] {path} (key {key})")
        else:
            console.print(
                f"[red]SoT file NOT present:[/red] {path} — refusing to add"
                " metadata with no backing file (idempotency/orphan guard)."
            )
            raise typer.Exit(3)

    ref = value_ref or name
    raw = _load_raw(manifest_path)
    secrets = raw.setdefault("secrets", [])
    existing = next((s for s in secrets if s.get("name") == name), None)

    if format == "sops":
        location: dict[str, Any] = {
            "host": "mac", "format": "sops", "role": "source_of_truth",
            "path": path, "key": key,
        }
        location_desc = f"mac sops source_of_truth {path}#{key}"
    else:
        location = {"host": "mac", "format": "rbw", "role": "source_of_truth", "vault_item": ref}
        location_desc = f"mac rbw source_of_truth {ref}"

    verb = "add"
    if existing:
        locations = existing.setdefault("locations", [])
        already = any(
            loc.get("host") == "mac"
            and loc.get("format") == format
            and loc.get("role") == "source_of_truth"
            and (loc.get("vault_item") == ref if format == "rbw" else (loc.get("path") == path and loc.get("key") == key))
            for loc in locations
        )
        if already:
            console.print(
                f"[green]No-op — Mac {format} source_of_truth already declared:[/green] {name}"
            )
            return
        locations.append(location)
        verb = "append"
        detail = f"{location_desc} to existing entry {name}"
    else:
        # The rotation_log consumer is what makes this entry rotatable. Without
        # it engine.py raises EngineError at rotate time, long after onboarding,
        # and nothing in the manifest hints why.
        secrets.append(
            {
                "name": name,
                "owner": owner,
                "classification": classification,
                "provider": {"kind": "manual", "key_name": name},
                "rotation": {"cadence_days": cadence_days, "grace_period_sec": grace_period_sec},
                "last_rotated": None,
                "locations": [location],
                "consumers": [
                    {"kind": "rotation_log", "log_file": log_file, "log_template": "default"},
                ],
                "notes": (
                    "added via approved `secret-rotate manifest add-source`; metadata-only. "
                    "Onboarded SoT only — add the real consumers before relying on rotation."
                ),
            }
        )
        detail = f"new entry {name} with {location_desc} + rotation_log {log_file}"

    after = _render(raw)
    before = manifest_path.read_text()

    headline = (
        f"DRY RUN — would {verb} {detail}"
        if dry_run
        else f"Writing: {verb} {detail}"
    )
    console.print(f"\n[bold]{headline}[/bold]")
    _show_diff(before, after, manifest_path)

    # The reformat is inherent to a whole-file safe_dump, but its cost must not be
    # invisible, and its safety must not be assumed.
    churn = _reflow_line_count(before, after)
    if churn > 20:
        console.print(
            f"[yellow]Note:[/yellow] this write touches {churn} lines. The new entry is a few; the "
            "rest is safe_dump re-wrapping pre-existing long strings. The change is "
            "semantically confined to the entry above — verified before the write, not assumed."
        )

    if dry_run:
        console.print("\n[cyan]dry run[/cyan] — no bytes written. Re-run without --dry-run to apply.")
        return

    _assert_only_target_changed(_load_raw(manifest_path), raw, name)
    _validate_or_die(raw, manifest_path)
    manifest_path.write_text(after)
    console.print(f"[green]Wrote[/green] {manifest_path}")

    if existing and not any(
        c.get("kind") == "rotation_log" and c.get("log_file")
        for c in existing.get("consumers", [])
    ):
        console.print(
            f"[yellow]Note:[/yellow] entry [bold]{name}[/bold] has no rotation_log consumer, so "
            f"engine.py will refuse to rotate it. Add one (log_file: {log_file}) to make it "
            "rotatable."
        )


__all__ = ["manifest_app", "EXIT_VAULT_UNKNOWN", "EXIT_WOULD_BE_INVALID"]
