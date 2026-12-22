# Included by the guarded upgrade runner. No daemon, scheduled job or network requests.
wh_status() (
    umask 022
    case "$1" in testing|confirmed|restored|inspect) ;; *) exit 1;; esac
    dir=/var/run/wirehound-upgrade
    mkdir -p "$dir" && printf '%s\n' "$1" >"$dir/state.next" && mv "$dir/state.next" "$dir/state"
)
wh_memory() {
    # Linux only. Do not consume the headroom needed for the prior plugin set.
    awk -v min="$1" '/^MemAvailable:/{ok=$2>=min} END{exit !ok}' "${2:-/proc/meminfo}"
}
wh_drain() {
    # Wait only for the old dashboard socket. Never change system TCP timers.
    for tick in $(seq 1 24);do
        netstat -ant | awk -v port="$1" '$4 ~ (":" port "$") && $6 == "TIME_WAIT" {found=1} END{exit !found}' || return 0
        sleep 3
    done
    return 1
}
wh_prune() (
    # Explicitly retired staging directories only. Keep rollback and active packages.
    cd "$1" && test "$(cat state)" = restored && test -f new/wirehound.ipk &&
    test ! -L new && test ! -L new/wirehound.ipk &&
    test "$(sha256sum new/wirehound.ipk | cut -d' ' -f1)" = "$2" &&
    rm new/wirehound.ipk
)
# The router IDS needs 224 MiB at launch. Leave another 16 MiB for
# package extraction and dashboard startup before it is checked.
wh_ids_preflight() {
    wh_memory 245760 "${1:-/proc/meminfo}"
}
