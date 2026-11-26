#!/usr/bin/env bash
# Builds the demo PKI in certs/out (ignored by git; run it again to get fresh short-lived certificates).
#   root CA (10 years) -> issuing CA (1 year) -> leaf certificates (1 day)
# plus a rogue CA and hostile certificates for the probe and the tests.
# Usage: bash certs/make-certs.sh [output-dir]
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: keep "/CN=..." as is.

# pwd -W gives a C:/... path in Git Bash (native openssl.exe cannot open /c/...); plain pwd elsewhere.
abs() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }
HERE="$(abs "$(dirname "$0")")"
TARGET="${1:-$HERE/out}"
# Guards: the folder is emptied below. It must resolve to a subfolder of certs/ (".." and links resolved),
# and be new, empty, or filled by this script before.
# Git Bash: cygpath turns C:/... into /c/... so both paths compare in the same form.
unix() { if command -v cygpath > /dev/null; then cygpath -u "$1"; else printf '%s' "$1"; fi; }
CERTS_REAL="$(realpath -m "$(unix "$(dirname "$0")")")"
TARGET_REAL="$(realpath -m "$(unix "$TARGET")")"
case "$TARGET_REAL" in
  "$CERTS_REAL"/?*) ;;
  *) echo "Refusing to use $TARGET: the output folder must be inside $CERTS_REAL/." >&2; exit 1 ;;
esac
if [ -d "$TARGET" ] && [ -n "$(ls -A "$TARGET")" ] && [ ! -f "$TARGET/crl/run.txt" ]; then
  echo "Refusing to use $TARGET: it is not empty and was not created by make-certs.sh." >&2
  exit 1
fi
mkdir -p "$TARGET"
export OUT="$(abs "$TARGET")"
CNF="$HERE/openssl.cnf"
rm -rf "${OUT:?}"/*

# A new path per run, so a CRL cached by the operating system from an earlier run is never reused.
RUN="$(date -u +%Y%m%d%H%M%S)"
CRL_BASE="http://localhost:5480/crl/$RUN"
export ROOT_CRL_URL="$CRL_BASE/root.crl"
export CRL_URL="$CRL_BASE/issuing.crl"
export SAN="DNS:localhost"
# Local listener for the AIA case: the probe records any request that reaches it.
export AIA_URL="http://localhost:5491/aia/$RUN/issuer.cer"
export AIA_CRL_URL="http://localhost:5491/aia/$RUN/issuer.crl"
TRUST="spiffe://nippysoft.test"

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$OUT/$1.key" 2>/dev/null; }
utc() { date -u -d "$1" +%Y%m%d%H%M%SZ; }
ca_db() {
  mkdir -p "$OUT/$1/newcerts"
  : > "$OUT/$1/index.txt"
  echo 1000 > "$OUT/$1/serial"
  echo 1000 > "$OUT/$1/crlnumber"
}

# issue NAME CN EXTENSIONS [openssl ca date options...]: a leaf certificate signed by the issuing CA.
issue() {
  local name="$1" cn="$2" ext="$3"; shift 3
  key "$name"
  openssl req -new -key "$OUT/$name.key" -subj "/CN=$cn" -config "$CNF" -out "$OUT/$name.csr"
  openssl ca -batch -notext -config "$CNF" -name issuing_ca -extensions "$ext" \
    -in "$OUT/$name.csr" -out "$OUT/$name.pem" "$@" 2>/dev/null
  rm "$OUT/$name.csr"
}

# Root and issuing CA.
ca_db root-db
ca_db issuing-db
key root
openssl req -x509 -new -key "$OUT/root.key" -subj "/CN=Nippysoft Demo Root CA" -days 3650 \
  -config "$CNF" -extensions root_ext -out "$OUT/root.pem"
key issuing
openssl req -new -key "$OUT/issuing.key" -subj "/CN=Nippysoft Demo Issuing CA" -config "$CNF" -out "$OUT/issuing.csr"
openssl ca -batch -notext -config "$CNF" -name root_ca -extensions issuing_ext -days 365 \
  -in "$OUT/issuing.csr" -out "$OUT/issuing.pem" 2>/dev/null
rm "$OUT/issuing.csr"

# Server: valid for "localhost" only.
SAN="DNS:localhost" issue server localhost server_ext -days 1

# Clients. Only billing is allowed to read orders.
SAN="URI:$TRUST/billing" issue billing billing client_ext -days 1
SAN="URI:$TRUST/billing" issue billing-next billing client_ext -days 1 # the renewed billing certificate
SAN="URI:$TRUST/reports" issue reports reports client_ext -days 1
SAN="URI:$TRUST/billing" issue billing-expired billing client_ext \
  -startdate "$(utc '-10 days')" -enddate "$(utc '-1 day')"
SAN="URI:$TRUST/billing" issue billing-future billing client_ext \
  -startdate "$(utc '+30 days')" -enddate "$(utc '+31 days')"
SAN="URI:$TRUST/billing" issue billing-serverauth billing client_serverauth_ext -days 1
SAN="URI:$TRUST/billing,URI:$TRUST/admin" issue billing-two-uris billing client_ext -days 1
issue billing-cn-only billing client_nosan_ext -days 1
SAN="URI:$TRUST/billing" issue billing-revoked billing client_ext -days 1
SAN="URI:$TRUST/billing" CRL_URL="http://localhost:5481/crl/$RUN/issuing.crl" \
  issue billing-crl-offline billing client_ext -days 1

# Self-signed copy of billing: same subject and SAN, no CA behind it.
key billing-selfsigned
SAN="URI:$TRUST/billing" openssl req -x509 -new -key "$OUT/billing-selfsigned.key" -subj "/CN=billing" -days 1 \
  -config "$CNF" -extensions selfsigned_client_ext -out "$OUT/billing-selfsigned.pem"

# A certificate signed with the billing leaf key, as if billing were a CA (it is CA:FALSE).
key billing-by-leaf
openssl req -new -key "$OUT/billing-by-leaf.key" -subj "/CN=billing" -config "$CNF" -out "$OUT/billing-by-leaf.csr"
SAN="URI:$TRUST/billing" openssl x509 -req -in "$OUT/billing-by-leaf.csr" -CA "$OUT/billing.pem" -CAkey "$OUT/billing.key" \
  -set_serial 0x2001 -days 1 -extfile "$CNF" -extensions client_ext -out "$OUT/billing-by-leaf.pem" 2>/dev/null
rm "$OUT/billing-by-leaf.csr"

# Rogue CA with a client and a server certificate that look right but chain to it.
key rogue-root
openssl req -x509 -new -key "$OUT/rogue-root.key" -subj "/CN=Nippysoft Demo Root CA" -days 3650 \
  -config "$CNF" -extensions rogue_root_ext -out "$OUT/rogue-root.pem"
rogue() {
  local name="$1" cn="$2" ext="$3"
  key "$name"
  openssl req -new -key "$OUT/$name.key" -subj "/CN=$cn" -config "$CNF" -out "$OUT/$name.csr"
  openssl x509 -req -in "$OUT/$name.csr" -CA "$OUT/rogue-root.pem" -CAkey "$OUT/rogue-root.key" \
    -set_serial "0x$(openssl rand -hex 8)" -days 1 -extfile "$CNF" -extensions "$ext" -out "$OUT/$name.pem" 2>/dev/null
  rm "$OUT/$name.csr"
}
SAN="URI:$TRUST/billing" rogue billing-rogue billing client_ext
SAN="DNS:localhost" rogue server-rogue localhost server_ext

# Revoke one client and publish both CRLs (DER, as served over HTTP).
openssl ca -batch -config "$CNF" -name issuing_ca -revoke "$OUT/billing-revoked.pem" -crl_reason keyCompromise 2>/dev/null
mkdir -p "$OUT/crl"
openssl ca -batch -config "$CNF" -name issuing_ca -gencrl -out "$OUT/issuing.crl.pem" 2>/dev/null
openssl ca -batch -config "$CNF" -name root_ca -gencrl -out "$OUT/root.crl.pem" 2>/dev/null
openssl crl -in "$OUT/issuing.crl.pem" -outform DER -out "$OUT/crl/issuing.crl"
openssl crl -in "$OUT/root.crl.pem" -outform DER -out "$OUT/crl/root.crl"
echo "$RUN" > "$OUT/crl/run.txt"

# A CA signed by the issuing CA despite its pathlen:0, and a billing client certificate under it.
# Issued after the CRLs, so the serials above and the CRL contents do not change.
issue subca "Nippysoft Demo Sub CA" subca_ext -days 1
key billing-under-subca
openssl req -new -key "$OUT/billing-under-subca.key" -subj "/CN=billing" -config "$CNF" -out "$OUT/billing-under-subca.csr"
SAN="URI:$TRUST/billing" openssl x509 -req -in "$OUT/billing-under-subca.csr" -CA "$OUT/subca.pem" -CAkey "$OUT/subca.key"   -set_serial 0x3001 -days 1 -extfile "$CNF" -extensions client_ext -out "$OUT/billing-under-subca.pem" 2>/dev/null
rm "$OUT/billing-under-subca.csr"

# An unknown CA (not sent in the handshake) whose leaves carry AIA and CDP towards the local listener.
key other-root
openssl req -x509 -new -key "$OUT/other-root.key" -subj "/CN=Elsewhere Demo CA" -days 3650   -config "$CNF" -extensions rogue_root_ext -out "$OUT/other-root.pem"
other() {
  local name="$1" cn="$2" ext="$3"
  key "$name"
  openssl req -new -key "$OUT/$name.key" -subj "/CN=$cn" -config "$CNF" -out "$OUT/$name.csr"
  openssl x509 -req -in "$OUT/$name.csr" -CA "$OUT/other-root.pem" -CAkey "$OUT/other-root.key"     -set_serial "0x$(openssl rand -hex 8)" -days 1 -extfile "$CNF" -extensions "$ext" -out "$OUT/$name.pem" 2>/dev/null
  rm "$OUT/$name.csr"
}
SAN="URI:$TRUST/billing" other billing-aia billing aia_client_ext
SAN="DNS:localhost" other server-aia localhost aia_server_ext

# Sanity check with OpenSSL itself: the good client verifies, the revoked one does not.
cat "$OUT/root.pem" > "$OUT/trust.pem"
cat "$OUT/issuing.crl.pem" "$OUT/root.crl.pem" > "$OUT/crls.pem"
openssl verify -CAfile "$OUT/trust.pem" -untrusted "$OUT/issuing.pem" -purpose sslclient "$OUT/billing.pem"
openssl verify -CAfile "$OUT/trust.pem" -untrusted "$OUT/issuing.pem" -CRLfile "$OUT/crls.pem" -crl_check_all \
  -purpose sslclient "$OUT/billing-revoked.pem" || true
openssl verify -CAfile "$OUT/trust.pem" -untrusted "$OUT/issuing.pem" -untrusted "$OUT/subca.pem"   -purpose sslclient "$OUT/billing-under-subca.pem" || true
ls "$OUT"
