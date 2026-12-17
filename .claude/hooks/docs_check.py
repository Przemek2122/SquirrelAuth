"""PreToolUse hook: before Claude runs git commit, make it check that the docs match the staged change."""
import json
import re
import subprocess
import sys

# docs/API.md is left out: the user asks for its updates
DOCS = ("README.md (with its Mermaid architecture diagram), AI_USAGE.md, any other .md file except docs/API.md, and "
        "comments in compose*.yaml and .env.example")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()


command = json.load(sys.stdin).get("tool_input", {}).get("command", "")
# Only a git commit run as a command, not the words inside a string
if not re.search(r"(?:^|[;&|(\n])\s*git(?:\s+-\S+(?:\s+[^-\s]\S*)?)*\s+commit\b", command):
    sys.exit(0)

try:
    tree = git("write-tree")
    marker = git("rev-parse", "--git-path", "docs-checked")
except (subprocess.CalledProcessError, OSError):
    sys.exit(0)

try:
    with open(marker, encoding="utf-8") as f:
        if f.read().strip() == tree:
            sys.exit(0)
except OSError:
    pass

print(json.dumps({"hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason":
        f"Docs check before commit: read the staged change (git diff --cached) and update {DOCS} where they no longer "
        "match it. Stage those doc edits, then run `git write-tree > \"$(git rev-parse --git-path docs-checked)\"` "
        "and commit again (stage everything before that step, so the commit command itself adds nothing). "
        "Tell the user which docs you changed, or that none needed changes.",
}}))
