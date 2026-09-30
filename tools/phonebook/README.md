# phonebook

Value-free credential index and helper CLI. The CLI supports explicit manifest and phonebook-document paths, and can be installed from a source checkout on macOS or Linux with Python 3.11+.

## Install from a checkout

```bash
bash scripts/install-phonebook.sh
```

The installer creates a dedicated virtual environment under `${XDG_DATA_HOME:-$HOME/.local/share}/phonebook/venv` and links `phonebook` into `${PHONEBOOK_BIN_DIR:-$HOME/.local/bin}`. It does not require a system-wide Python package install, macOS Keychain, or a hard-coded `~/infra-manager` path. Ensure the bin directory is on `PATH`.

To install from a different checkout or use a different Python:

```bash
PHONEBOOK_INSTALL_DIR=/path/to/checkout/tools/phonebook \
PYTHON=python3.12 \
bash /path/to/checkout/scripts/install-phonebook.sh
```

The installed environment currently installs from the local source directory; it is not yet a published package index release. Re-run the installer after switching to a different checkout if the installed command should use that checkout's code.

## Configuration paths

Pass explicit paths when running a repo-local manifest:

```bash
phonebook --manifest ./secrets-manifest.yaml \
  --phonebook ./docs/security/PHONEBOOK.md list
```

The CLI also accepts `PHONEBOOK_MANIFEST` and `PHONEBOOK_DOC`. Otherwise, when `XDG_CONFIG_HOME` is set, defaults are:

- `$XDG_CONFIG_HOME/phonebook/secrets-manifest.yaml`
- `$XDG_CONFIG_HOME/phonebook/PHONEBOOK.md`

Without XDG configuration, it preserves the existing repo-relative defaults. `--manifest` and `--phonebook` command-line options take precedence over environment variables.

## Linux portability scope

The installed package, help, and metadata-only commands such as `list` and `find` can run on Linux with a supplied manifest. This change does **not** make secret retrieval portable: `phonebook use` still requires the existing manifest source-of-truth policy and its configured reader (currently Mac-hosted rbw/SOPS assumptions). It does not install rbw, configure vault access, or enable Linux secret injection. Do not infer that Linux installation alone authorizes or supports retrieval of secrets on that host.
