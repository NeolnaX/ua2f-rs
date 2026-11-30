#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lifecycle.sh"
TEST_DIR="$(mktemp -d /tmp/ua2f-lifecycle-test.XXXXXX)"
trap 'rm -rf "$TEST_DIR"' EXIT
UCI_BACKUP_READY=0
ROUTER_TOUCHED=0
FAIL_COPY=0
FAIL_RESTORE=0
log() { printf '%s\n' "$*"; }
rsh() {
    local code="$*"
    code="${code//\/etc\/config\/ua2f_rs/$TEST_DIR/config}"
    code="${code//\/tmp\/ua2f-bench-uci./$TEST_DIR/ua2f-bench-uci.}"
    code="${code//fw4 reload/:}"
    code="${code//\/etc\/init.d\/ua2f-rs restart/:}"
    if [ "$FAIL_COPY" = 1 ] && [[ "$code" == *mktemp* ]]; then return 1; fi
    if [ "$FAIL_RESTORE" = 1 ] && [[ "$code" == *'test -f'* ]]; then return 1; fi
    # Map sandbox backup paths back to the runner's validated namespace.
    bash -c "$code" | sed "s|$TEST_DIR/ua2f-bench-uci.|/tmp/ua2f-bench-uci.|g"
}
for config in first_config user_changed_config; do
    printf '%s\n' "$config" > "$TEST_DIR/config"
    backup_router_config
    backup="$ORIG_BACKUP_FILE"
    printf 'benchmark\n' > "$TEST_DIR/config"
    restore_router_config
    [ "$(<"$TEST_DIR/config")" = "$config" ]
    [ ! -e "$TEST_DIR/${backup##*/}" ]
done
UCI_BACKUP_READY=0
FAIL_COPY=1
if backup_router_config; then echo 'FAIL: copy failure accepted'; exit 1; fi
[ "$UCI_BACKUP_READY" = 0 ]
FAIL_COPY=0
backup_router_config
FAIL_RESTORE=1
if restore_router_config; then echo 'FAIL: restore failure accepted'; exit 1; fi
[ -f "$TEST_DIR/${ORIG_BACKUP_FILE##*/}" ]
FAIL_RESTORE=0
restore_router_config

# A TERM must not return to the test workload; EXIT performs exactly one cleanup.
set +e
bash -c 'source "$1/lifecycle.sh"; signal_log="$2"; cleanup() { echo restored >> "$signal_log"; }; install_cleanup_traps; kill -TERM $$; echo unsafe >> "$signal_log"' _ "$SCRIPT_DIR" "$TEST_DIR/signal"
status=$?
set -e
[ "$status" = 143 ]
[ "$(<"$TEST_DIR/signal")" = restored ]
echo '[test_lifecycle] backup, failed copy/restore, two runs and TERM passed'
