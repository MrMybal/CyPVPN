#!/usr/bin/env bash
set -euo pipefail
# A new network namespace contains all test routes. The application stays unprivileged.
# Run as the regular VM user: tools/test-system-linux.sh build/linux
build=$(realpath "${1:-build/linux}")
test_uid=$(id -u)
test_user=$(id -un)
if [[ "$test_uid" == 0 ]]; then echo 'Run from an unprivileged account with sudo.' >&2; exit 1; fi
sudo unshare --net --mount --fork /bin/bash -s -- "$build" "$test_uid" "$test_user" "${CYPVPN_TEST_CRASH_HELPER:-}" <<'ROOT'
set -euo pipefail
build=$1; test_uid=$2; test_user=$3
export CYPVPN_TEST_CRASH_HELPER=$4
ip link set lo up
state=$(mktemp -d /run/cypvpn-test-XXXXXX)
chown "$test_uid" "$state"
chmod 700 "$state"
trap 'rm -f -- "$state/client.pid" "$state/helper.pid" "$state/helper.log" "$state/helper.sock" "$state/crash.ready"; rmdir -- "$state"' EXIT
ip -j route show table all > "$build/routes-before.json"
runuser -u "$test_user" -- env CYPVPN_ISOLATED_TEST_VM=1 CYPVPN_TEST_CRASH_HELPER="${CYPVPN_TEST_CRASH_HELPER:-}" "$build/tests/cypvpn_system_tests" "$build/bridge/libcypvpn-teststack.so" "$state/helper.sock" "$state" &
app=$!
for i in $(seq 1 200); do [[ -s "$state/client.pid" ]] && break; sleep 0.05; done
client=$(cat "$state/client.pid")
"$build/cypvpn_helper" "$state/helper.sock" "$client" "$test_uid" > "$state/helper.log" 2>&1 &
helper=$!
printf '%s\n' "$helper" > "$state/helper.pid"
chown "$test_uid" "$state/helper.pid"
if [[ -n "${CYPVPN_TEST_CRASH_HELPER:-}" ]]; then
    (for i in $(seq 1 400); do [[ -s "$state/crash.ready" ]] && { kill -KILL "$helper"; exit 0; }; sleep 0.05; done) &
fi
set +e
wait "$app"; result=$?
wait "$helper"; helper_result=$?
set -e
cat "$state/helper.log"
ip -j route show table all > "$build/routes-after.json"
cmp "$build/routes-before.json" "$build/routes-after.json"
if ip -o link show | grep -q 'cp7d0000000000'; then echo 'interface leaked' >&2; exit 1; fi
[[ "$result" == 0 ]]
if [[ -n "${CYPVPN_TEST_CRASH_HELPER:-}" ]]; then [[ "$helper_result" == 137 ]]; else [[ "$helper_result" == 0 ]]; fi
echo 'Native interface and route cleanup: PASS'
ROOT
