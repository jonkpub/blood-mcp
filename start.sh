#!/usr/bin/env bash
# Owner-side launcher. Keep stdout available for MCP or the Iroh address.
set -euo pipefail
umask 077

fail() { printf 'blood-mcp: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: ./start.sh init STATE
       ./start.sh stdio STATE [CLIENT]        # read-only, default ClientA
       ./start.sh http STATE [PORT]           # OAuth, loopback, default 8716
       ./start.sh iroh STATE HOST [local|relay]  # OAuth + private socket, default local
Use a new directory for init. Run --help without state for these instructions.
HELP
}

case ${1:-} in
    -h|--help) usage; exit 0 ;;
    init) [[ $# == 2 ]] || fail 'expected init STATE' ;;
    stdio|http) [[ $# == 2 || $# == 3 ]] || fail 'expected STATE and at most one option' ;;
    iroh) [[ $# == 3 || $# == 4 ]] || fail 'expected iroh STATE HOST [local|relay]' ;;
    *) usage >&2; exit 2 ;;
esac

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
export BLOOD_MCP_HOME="$root"
bridge="$root/blood-mcp"
[[ -x $bridge ]] || fail 'build first with blood build blood_mcp.main -o ./blood-mcp'
[[ -n $2 ]] || fail 'empty state path'
state=$2
[[ $state == /* ]] || state=$PWD/$state
if [[ $1 == init ]]; then
    # The native initializer chmods existing directories. Never reuse one here.
    mkdir -m 700 -- "$state" || fail 'init requires a new directory under an existing parent'
    exec "$bridge" init "$state"
fi
[[ -d $state/review.git && ! -L $state ]] || fail 'expected an initialized private state directory'
if [[ $1 == stdio ]]; then
    client=${3-ClientA}
    [[ -n $client && $client != -* ]] || fail 'invalid client label'
    exec "$bridge" stdio "$state" --client "$client"
fi

[[ -f $state/oauth.json ]] || fail 'configure private oauth.json before starting HTTP or Iroh'
if [[ $1 == http ]]; then
    unset BLOOD_MCP_UNIX
    port=${3-8716}
    [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || fail 'invalid port'
    exec "$bridge" http "$state" --port "$port"
fi

(( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 3) )) ||
    fail 'Iroh supervision requires Bash 4.3 or newer'
mode=${4-local}
[[ $mode == local || $mode == relay ]] || fail 'expected local or relay'
adapter=${BLOOD_MCP_IROH:-$root/iroh-adapter/target/debug/blood-mcp-iroh}
[[ -x $adapter ]] || fail 'build the adapter with cargo build --locked in iroh-adapter'
[[ -f $state/service.key && -f $state/peers.json ]] || fail 'configure service.key and peers.json first'

# Never unlink a previously configured socket or leave one child running alone.
backend=
server=
runtime=$(mktemp -d "$state/run.XXXXXXXX")
socket=$runtime/mcp.sock
cleanup() {
    trap - EXIT INT TERM HUP
    for pid in "$server" "$backend"; do
        if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi
    done
    wait || true
    if [[ -S $socket ]]; then unlink "$socket"; fi
    rmdir "$runtime"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
BLOOD_MCP_UNIX="$socket" "$bridge" http "$state" >&2 &
backend=$!
for ((i=0; i<200; i++)); do
    [[ -S $socket ]] && break
    kill -0 "$backend" 2>/dev/null || fail 'backend exited during startup'
    sleep 0.05
done
[[ -S $socket ]] || fail 'backend socket unavailable'
"$adapter" serve "$state/service.key" "$state/peers.json" "$3" "$mode" "$socket" &
server=$!
wait -n
