#!/usr/bin/env bash
# Sourced by the runner and lifecycle tests. rsh executes on the selected router.
backup_router_config() {
    ORIG_BACKUP_FILE="$(rsh "b=\$(mktemp /tmp/ua2f-bench-uci.XXXXXX) || exit 1
        if cp /etc/config/ua2f_rs \"\$b\"; then printf '%s\\n' \"\$b\";
        else rm -f \"\$b\"; exit 1; fi")" || return 1
    # Never interpolate an unexpected remote response into a restore command.
    [[ "$ORIG_BACKUP_FILE" =~ ^/tmp/ua2f-bench-uci\.[A-Za-z0-9]+$ ]] || return 1
    UCI_BACKUP_READY=1
    ROUTER_TOUCHED=1
}

restore_router_config() {
    rsh "test -f '${ORIG_BACKUP_FILE}' &&
        cp '${ORIG_BACKUP_FILE}' /etc/config/ua2f_rs &&
        fw4 reload >/dev/null 2>&1 &&
        /etc/init.d/ua2f-rs restart >/dev/null 2>&1 &&
        rm -f '${ORIG_BACKUP_FILE}'" || {
        log "ERROR: router restore failed; backup retained at ${ORIG_BACKUP_FILE}"
        return 1
    }
    UCI_BACKUP_READY=0
}

install_cleanup_traps() {
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}
