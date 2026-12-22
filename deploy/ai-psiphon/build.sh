#!/bin/sh
# Run in a disposable, independently verified Psiphon v2.0.44 source tree.
set -eu
umask 077
export CGO_ENABLED=0 GOTOOLCHAIN=local
test -f ConsoleClient/main.go
test ! -e ./psiphon-private
go telemetry off
python3 - <<'PY'
from pathlib import Path

path = Path("psiphon/serverApi.go")
source = path.read_text()
for method in ("DoConnectedRequest", "DoStatusRequest"):
    signature = "func (serverContext *ServerContext) " + method + "(controller *Controller) error {"
    if source.count(signature) != 1 or "unused" + method in source:
        raise SystemExit("Expected a clean v2.0.44 source tree")
    replacement = signature + "\n\t// Shahrah private build: do not send usage reports.\n\treturn nil\n}\n\n"
    source = source.replace(signature, replacement + signature.replace(method, "unused" + method))
path.write_text(source)
PY
go build -trimpath -ldflags="-s -w" -o ./psiphon-private ./ConsoleClient
go version -m ./psiphon-private
