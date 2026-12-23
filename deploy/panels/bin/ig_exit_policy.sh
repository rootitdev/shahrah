#!/usr/bin/env bash
# Fixed command for the controller's dedicated SSH identity.
set -euo pipefail
test -z "${SSH_ORIGINAL_COMMAND:-}"
umask 077
exec 9>/run/lock/shahrah-ig-policy.lock
flock -w 8 9
pid=$(pgrep -x xray.real)
if ! [[ "$pid" =~ ^[0-9]+$ ]]; then
    echo "Expected exactly one running xray.real process" >&2
    exit 1
fi
exec /usr/bin/python3 -B /usr/local/lib/instagram-multiplier/ig_runtime.py \
    --pid "$pid" --state /run/shahrah-ig-policy.state "$@"
