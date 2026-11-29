#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
work=$(mktemp -d)
pid=
cleanup() {
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
export UFT_PASSWORD=$(openssl rand -base64 24)
mkdir "$work/build" "$work/files"
javac --release 11 -encoding UTF-8 -d "$work/build" src/*.java test/SessionTest.java
bash setup-demo.sh "$work/runtime"
printf '127.0.0.1 localhost wrong.lab\n' > "$work/hosts"
keys="$work/runtime/keys"
java -cp "$work/build" Server 127.0.0.1 0 "$keys/server.p12" "$keys/trust.p12" "$work/runtime/store" >"$work/server.log" 2>&1 &
pid=$!
for ((i=0; i<100; i++)); do
  if grep -q '^Listening ' "$work/server.log"; then break; fi
  if ! kill -0 "$pid" 2>/dev/null; then cat "$work/server.log"; exit 1; fi
  sleep 0.1
done
port=$(sed -n 's/^Listening 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$work/server.log")
if [[ -z $port ]]; then cat "$work/server.log"; echo "Server did not start" >&2; exit 1; fi
head -n 1 "$work/server.log"
java -Djdk.net.hosts.file="$work/hosts" -cp "$work/build" SessionTest localhost "$port" "$keys" "$work/files"
if compgen -G "$work/runtime/store/alice/.upload-*.part" >/dev/null; then echo "Partial upload remains" >&2; exit 1; fi
echo "PASS  Interrupted upload temporary file removed"
