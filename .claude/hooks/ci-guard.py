#!/usr/bin/env python3
"""PreToolUse hook (Bash): keep CI waits off the main session (spec 04 §CI hand-off).

Pushes, PR merges, and CI watches start or wait on GitHub Actions runs, so the main session hands
them to the background `ci-shipper` agent. The agent marks each such command with the prefix
DRIVEBY_CI_AGENT=1, which this hook lets through. Any other command is allowed unchanged.
"""
import json
import re
import sys

MARKER = "DRIVEBY_CI_AGENT=1"

# Commands that start a CI run or wait for one.
GUARDED = [
    (re.compile(r"\bgit\s+push\b"), "git push"),
    (re.compile(r"\bgh\s+pr\s+merge\b"), "gh pr merge"),
    (re.compile(r"\bgh\s+pr\s+checks\b[^\n;&|]*--watch\b"), "gh pr checks --watch"),
    (re.compile(r"\bgh\s+run\s+watch\b"), "gh run watch"),
]


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0  # Not our business; never break the tool call on bad input.

    if payload.get("agent_type") == "ci-shipper":
        return 0
    command = str((payload.get("tool_input") or {}).get("command", ""))
    if MARKER in command:
        return 0

    hits = [name for pattern, name in GUARDED if pattern.search(command)]
    if not hits:
        return 0

    reason = (
        f"Blocked in the main session: {', '.join(hits)} starts or waits on a GitHub CI run "
        "(spec 04 §CI hand-off). Hand it to the background agent instead: "
        "Agent(subagent_type='ci-shipper', run_in_background) with the branch, the action "
        "(push / push and merge / tag), and the PR title and body if a new PR is needed. "
        "Keep working while it runs, and relay its report to the owner when it finishes. "
        "(Only the bootstrap push of R-001 is done in the main session, with the marker.)"
    )
    json.dump(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        },
        sys.stdout,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
