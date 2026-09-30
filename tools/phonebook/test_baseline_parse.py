#!/usr/bin/env python3
"""Tests for baseline_parse — counting + value-free output guarantee.

Run: python3 tools/phonebook/test_baseline_parse.py
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import baseline_parse as bp  # noqa: E402

FAKE = "FAKE-TEST-TOKEN-9999sk-ant-deadbeefdeadbeefdeadbeefdeadbeef"


def _event(cwd, cmd):
    return json.dumps({
        "type": "assistant",
        "cwd": cwd,
        "timestamp": "2026-05-19T00:00:00.000Z",
        "message": {
            "usage": {"output_tokens": 120, "cache_creation_input_tokens": 0},
            "content": [
                {"type": "tool_use", "name": "Bash", "input": {"command": cmd}}
            ],
        },
    })


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d) / "-Users-d8vee-infra-manager-feat-x"
        proj.mkdir()
        jf = proj / "sess.jsonl"
        leak = (
            f'ssh pi5 "awk -F= \'/SENTRY/{{print $2}}\' .env"  # {FAKE}'
        )
        jf.write_text("\n".join([
            _event("/Users/d8vee/infra-manager-feat-x", leak),
            _event("/Users/d8vee/speak-friend-smoke", "ssh pi4 \"awk -F= '/API_KEY/' x\""),
            _event("/Users/d8vee/agent_response-fix", "ssh oci 'awk /TOKEN/ .env'"),
            _event("/Users/d8vee/wa-agent", "git status"),  # non-match
        ]) + "\n")

        res = bp.run(Path(d))

        # 1. counts the planted leak lines (3 ssh-awk, 1 clean)
        if res["m1_ssh_awk_invocations"] != 3:
            failures.append(f"expected 3 incidents, got {res['m1_ssh_awk_invocations']}")

        # 2. cwd normalization buckets correctly
        byp = res["m4_by_project"]
        for want in ("infra-manager", "speak-friend", "agent_response"):
            if byp.get(want) != 1:
                failures.append(f"project {want} expected 1, got {byp.get(want)}")

        # 3. scope gate: 2/3 in {infra-manager, speak-friend} = 66.7% -> C2a
        if res["gate_verdict"] != "C2a CONFIRMED":
            failures.append(f"gate verdict {res['gate_verdict']} (ratio {res['gate_ratio_pct']})")

        # 4. CRITICAL: planted token absent from rendered, redacted report
        rendered = bp.redact(json.dumps(res))
        if "FAKE-TEST-TOKEN-9999" in rendered or "sk-ant-" in rendered:
            failures.append("planted token leaked into report output")
        # redact() must neutralize the token shape itself
        if "<REDACTED>" not in bp.redact(FAKE):
            failures.append("redact() failed to mask sk-ant- shape")

    if failures:
        print("FAIL:")
        for f in failures:
            print("  -", f)
        return 1
    print("PASS: 4/4 checks (counts, cwd-normalize, scope-gate, value-free)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
