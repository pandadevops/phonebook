# SPDX-License-Identifier: Apache-2.0
"""leakguard — credential-material detection and redaction. The bottom layer.

Nothing here imports phonebook or rotator. This package is what the other two
depend on, and what other repos vendor:

  * ``redact``               value-shape redaction patterns. Canonical SoT.
    ``pandadevops/claude-config`` vendors this file as
    ``lib/phonebook_redact.py``; ``redact-regex-drift-check`` in infra-manager
    diffs the two and is ``allow_failure: false`` (PAN-793).
  * ``credential_shapes``    what counts as credential material, for the
    value-free gates. One definition, several callers — see its docstring for
    the placeholder-awareness rule that is load-bearing in every regex.
"""

__version__ = "0.2.6"
