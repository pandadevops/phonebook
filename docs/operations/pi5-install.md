# Pi 5 install and update

The Pi 5 (`192.168.0.242`) runs `phonebook` from a git clone of this repo,
installed into a per-user virtual environment. It is currently a **read-only**
consumer: a GitLab deploy token with `read_repository` scope only.

## Layout on the Pi

| Path | Purpose |
|---|---|
| `~/src/phonebook` | git clone of this repo (branch `main`) |
| `~/.local/share/phonebook/venv` | Python 3.14 virtualenv holding the package |
| `~/.local/bin/phonebook` | symlink into that venv |
| `~/.config/phonebook/secrets-manifest.yaml` | manifest |
| `~/.config/phonebook/PHONEBOOK.md` | phonebook document |

## Update procedure

```bash
cd ~/src/phonebook
git pull --ff-only
PHONEBOOK_INSTALL_DIR="$HOME/src/phonebook/tools/phonebook" \
  bash scripts/install-phonebook.sh
```

Then confirm:

```bash
cd /            # outside the clone, so defaults resolve via ~/.config
~/.local/bin/phonebook list
```

## Credential

Deploy token `pi5_phonebook_ro`, scope `read_repository`, expires 2027-09-30.
It is stored in `~/.git-credentials` on the Pi. `credential.helper=store` is set
**locally in the clone**, not globally — setting it globally on that host would
change how every other repository there authenticates.

Push is rejected with HTTP 403. That is the intended boundary: the Pi consumes
this repo, it does not contribute to it.

## Scope reminder

This install provides metadata-only commands (`list`, `find`, `coverage`,
`where`). `phonebook use` still requires the manifest source-of-truth policy
and its configured reader, which is not set up on the Pi. No secret retrieval,
rbw, or Vault integration is enabled there.
