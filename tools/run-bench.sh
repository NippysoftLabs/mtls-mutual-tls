#!/usr/bin/env bash
# Fresh PKI, fresh server, then the probe. Writes results/hostile.txt and results/server-tls.txt.
# Some cases need a process where nothing is cached yet, so they run first, each in its own process.
set -euo pipefail
cd "$(dirname "$0")/.."

bash certs/make-certs.sh > /dev/null 2>&1
dotnet build MutualTlsDemo.slnx -v q -nologo > /dev/null

log="$(mktemp)"
dotnet run --no-build --project src/Orders.Api -- --environment Production \
  --Logging:LogLevel:Orders.Api=Debug > "$log" 2>&1 &
for _ in $(seq 1 60); do
  curl -s -o /dev/null http://localhost:5480/ && break
  sleep 0.5
done

probe() { dotnet run --no-build --project tools/Probe -- certs/out https://localhost:5443 "$@"; }
{
  probe crl-offline-first
  probe no-cert-first | grep -v '^# runtime'
  probe no-cert-after-billing | grep -v '^# runtime'
  probe all | grep -v '^# runtime'
} > results/hostile.txt

# Stop the server (Windows: the process is Orders.Api.exe; elsewhere: Orders.Api).
powershell -NoProfile -Command "Get-Process Orders.Api -ErrorAction SilentlyContinue | Stop-Process -Force" 2>/dev/null \
  || pkill -f Orders.Api || true
grep -E 'TLS (rejected|client certificate check)' "$log" | sed 's/^ *//' > results/server-tls.txt
rm -f "$log"
cat results/hostile.txt
