#!/usr/bin/env bash
# Drop-in Git pre-commit hook: blocks committing CRITICAL or HIGH AI-generated code flaws.
# Install: cp hooks/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
set -euo pipefail

SCANNER="${AI_SEC_SCANNER:-skills/ai-code-security/scripts/sec_scan.py}"
if [ ! -f "$SCANNER" ]; then
  SCANNER=".agents/skills/ai-code-security/scripts/sec_scan.py"
fi

if [ ! -f "$SCANNER" ]; then
  echo "[ai-code-security] Scanner not found; set AI_SEC_SCANNER path." >&2
  exit 0
fi

STAGED=$(git diff --cached --name-only --diff-filter=ACM)
if [ -z "$STAGED" ]; then
  exit 0
fi

FAILED=0
while IFS= read -r file; do
  [ -f "$file" ] || continue
  if ! python3 "$SCANNER" "$file" --fail-on high; then
    FAILED=1
  fi
done <<< "$STAGED"

if [ "$FAILED" -ne 0 ]; then
  echo "[ai-code-security] Commit blocked: fix CRITICAL/HIGH findings above (or add '# sec-scan:ignore' on verified safe lines)." >&2
  exit 1
fi
