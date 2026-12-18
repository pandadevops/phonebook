# Headless Linux & Raspberry Pi Read-Only Install

A headless Linux host or Raspberry Pi (such as a Pi 5 arm64 node) can install `phonebook` from a git clone into an isolated user virtual environment as a **read-only metadata consumer** or as an unattended rotation runner when explicitly provisioned with a local source-of-truth backend.

## Standard Layout

| Path | Purpose |
|---|---|
| `~/src/phonebook` | Git clone of this repository (`main`) |
| `~/.local/share/phonebook/venv` | Per-user Python 3.11+ virtualenv holding `leakguard`, `phonebook`, and `secret-rotator` |
| `~/.local/bin/phonebook` | Symlink (or resolver shim) into that virtualenv |
| `~/.config/phonebook/secrets-manifest.yaml` | Manifest metadata |
| `~/.config/phonebook/PHONEBOOK.md` | Rendered value-free index |

## Install & Update Procedure

```bash
cd ~/src/phonebook
git pull --ff-only
bash scripts/install-phonebook.sh
```

Do not pass `PHONEBOOK_INSTALL_DIR` pointing at a single subdirectory: the installer derives the repository root automatically and installs `tools/leakguard`, `tools/phonebook`, and `tools/rotator` in dependency order.

Verify from outside the checkout so defaults resolve through `~/.config/phonebook/`:

```bash
cd /
~/.local/bin/phonebook list
~/.local/bin/phonebook doctor
```

## Read-Only Deploy Token Pattern

For hosts that only consume this repository:
- Issue a read-only deploy token (`read_repository` scope only) rather than an operator Personal Access Token.
- Configure `git config --local credential.helper store` **locally inside the clone** rather than `--global`, so other repositories on the host keep their own authentication policies.
- Pushes from the read-only clone are rejected by design (`HTTP 403`).

## Scope Reminder

A metadata-only install enables `list`, `find`, `coverage`, `where`, and `doctor`. Running `phonebook use` or live rotations on Linux requires an explicitly configured and unlocked source-of-truth backend on that host (`rbw` agent or `sops` + `age` identity).
