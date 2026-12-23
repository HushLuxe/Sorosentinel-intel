#!/usr/bin/env bash
# upgrade-p30.sh — Automates Protocol 30 upgrade execution (Issue #37)
#
# Prerequisite: Cooldown window must have elapsed (2026-11-03T21:30:21Z).
# Runbook reference: ARCHITECTURE §12, docs/site/status.md.
#
# Usage:
#   scripts/upgrade-p30.sh            run the upgrade
#   scripts/upgrade-p30.sh --dry-run  print the planned steps; change nothing

set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -h | --help)
      sed -n '/^# Usage:/,/^$/p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "upgrade-p30.sh: unknown argument: $arg (try --dry-run or --help)" >&2
      exit 2
      ;;
  esac
done

# run executes a command that changes the working tree, or only prints it under
# --dry-run. Every step that writes a file goes through here, so a rehearsal
# cannot miss one.
run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] would run:'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

TARGET_DATE="2026-11-03T21:30:21Z"
TARGET_EPOCH=$(date -u -j -f "%Y-%m-%dT%H:%M:%SZ" "$TARGET_DATE" +%s 2>/dev/null || date -u -d "$TARGET_DATE" +%s)
CURRENT_EPOCH=$(date -u +%s)

echo "=== SoroSentinel Intel Protocol 30 Upgrade Helper ==="
if [ "$DRY_RUN" -eq 1 ]; then
  echo "Mode: dry run. No file is changed and no command below is executed."
fi
echo "Target cooldown eligibility: $TARGET_DATE (epoch: $TARGET_EPOCH)"
echo "Current system time:         $(date -u +"%Y-%m-%dT%H:%M:%SZ") (epoch: $CURRENT_EPOCH)"

if [ "$CURRENT_EPOCH" -lt "$TARGET_EPOCH" ]; then
  DIFF=$((TARGET_EPOCH - CURRENT_EPOCH))
  HOURS=$((DIFF / 3600))
  MINUTES=$(((DIFF % 3600) / 60))
  echo ""
  if [ "$DRY_RUN" -eq 1 ]; then
    # A rehearsal is meant to be run before the window opens, so report the
    # state and carry on. A real run still refuses below.
    echo "[!] Cooldown period has not elapsed yet per AGENTS.md §6."
    echo "    Eligible in: ${HOURS}h ${MINUTES}m (at ${TARGET_DATE})."
    echo "    A real run would stop here with exit status 1."
  else
    echo "[-] ERROR: Cooldown period has not elapsed yet per AGENTS.md §6."
    echo "    Eligible in: ${HOURS}h ${MINUTES}m (at ${TARGET_DATE})."
    echo "    Do not bypass without maintainer written approval."
    exit 1
  fi
else
  echo "[+] Cooldown cleared. Proceeding with Protocol 30 upgrade..."
fi

cd "$(dirname "$0")/.."

echo "[+] Bumping go-stellar-sdk to v0.8.0..."
run go get github.com/stellar/go-stellar-sdk@v0.8.0
run go mod tidy

echo "[+] Updating MaxProtocol to 30 in xdrcompat..."
run sed -i '' 's/const MaxProtocol = 29/const MaxProtocol = 30/' internal/ingest/xdrcompat/xdrcompat.go

echo "[+] Running test suite and verification..."
run make verify

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[+] Dry run complete: 4 steps planned, nothing executed, no file changed."
else
  echo "[+] Protocol 30 upgrade verified successfully!"
fi
