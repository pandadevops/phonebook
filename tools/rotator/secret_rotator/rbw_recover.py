"""rbw_recover — PAN-1120 post-VW-master-password-rotation rbw cache recovery.

After a Vaultwarden master-password rotation, rbw's local cache
(`~/Library/Caches/rbw/<host>:<email>.json`) is KDF-key-orphaned: every cached
token is server-invalid AND the cache is undecryptable. `rbw sync` then fails
opaquely (`failed to parse JSON: missing field 'access_token' at line 1 column
25` == OAuth2 `invalid_grant`), and pinentry-mac can poison the macOS Keychain
with a first-typo'd password, looping "Password is incorrect" for hours.

This runs the MECHANICAL recovery (stop-agent + purge + clear the poisoned
keychain) so the only remaining step is one clean `rbw login`. The login itself
stays manual on purpose — it needs the operator to type the NEW master password
at pinentry (and verify it is accepted BEFORE checking "Save in Keychain").
Feeding the password non-interactively to rbw/pinentry is fragile and is the
deferred "better" path (PAN-1120 option 3 + a vw_master_password provider).
"""
from __future__ import annotations

import platform
import subprocess

# Best-effort teardown — order matters: stop the agent (releases file locks)
# before purging the cache.
STEPS_COMMON = [
    ["rbw", "stop-agent"],
    ["rbw", "purge"],
]
# macOS-only: clears the pinentry-mac Keychain entry that caches a first-typo
# password and causes the multi-hour "Password is incorrect" loop.
STEP_MAC_KEYCHAIN = ["security", "delete-generic-password", "-s", "pinentry-mac"]

NEXT_STEPS = (
    "rbw cache purged + keychain cleared. Remaining step is MANUAL (needs the "
    "NEW master password at pinentry):\n"
    "  rbw login            # verify the password is ACCEPTED before checking 'Save in Keychain'\n"
    "  rbw sync\n"
    "  rbw list | head -3   # confirm recovery"
)


def recover_rbw(dry_run: bool = False, runner=subprocess.run) -> dict:
    """Run the mechanical rbw recovery. Returns a result dict.

    `login_required` is always True — `rbw login` is interactive and is never
    auto-run here. Non-zero rc on any step is tolerated: purge / stop-agent /
    keychain-delete are each legitimately a no-op (e.g. keychain entry absent =
    `security` rc 44, agent already stopped), and the goal is best-effort
    teardown, not strict success.
    """
    # ponytail: best-effort teardown, tolerate no-op rc; do NOT auto-`rbw login`
    # (interactive pinentry). Upgrade path = a vw_master_password provider that
    # feeds the new password via PIN_PROGRAM (PAN-1120 option 3).
    steps = list(STEPS_COMMON)
    if platform.system() == "Darwin":
        steps.append(STEP_MAC_KEYCHAIN)

    ran = []
    for cmd in steps:
        if dry_run:
            ran.append((cmd, "skipped"))
            continue
        r = runner(cmd, capture_output=True, text=True, check=False)
        ran.append((cmd, f"rc={r.returncode}"))
    return {"steps": ran, "login_required": True, "next_steps": NEXT_STEPS}


def main() -> None:
    res = recover_rbw()
    for cmd, status in res["steps"]:
        print(f"  ran {' '.join(cmd)} -> {status}")
    print()
    print(res["next_steps"])


if __name__ == "__main__":
    main()
