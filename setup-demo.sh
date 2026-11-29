#!/usr/bin/env bash
set -eu
umask 077
: "${UFT_PASSWORD:?Set UFT_PASSWORD to at least 6 characters}"
if (( ${#UFT_PASSWORD} < 6 )); then echo 'Use at least 6 characters' >&2; exit 1; fi
root=${1:-runtime}
mkdir -- "$root"
root=$(cd -- "$root" && pwd)
mkdir -m 700 "$root/keys" "$root/store" "$root/store/alice" "$root/store/bob"
cd "$root/keys"
# The demo CA only exists during provisioning. Distribute only the matching
# endpoint identity and trust.p12 to each process.
issuer=$(mktemp -d "$root/issuer.XXXXXXXX")
trap 'rm -rf -- "$issuer"' EXIT
cat > "$issuer/ca.cnf" <<'CONF'
[req]
distinguished_name=dn
x509_extensions=ca
[dn]
[ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
CONF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$issuer/ca.key" -out "$issuer/ca.crt" -days 365 -subj '/CN=UFT lab CA' \
  -config "$issuer/ca.cnf"
keytool -importcert -noprompt -alias uft-ca -file "$issuer/ca.crt" -keystore trust.p12 \
  -storetype PKCS12 -storepass:env UFT_PASSWORD
for id in server alice bob; do
  if [[ $id == server ]]; then
    usage=serverAuth
    names='DNS:localhost,IP:127.0.0.1'
  else
    usage=clientAuth
    names="URI:urn:uft:user:$id"
  fi
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$issuer/$id.key" -out "$issuer/$id.csr" -subj "/CN=$id"
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    "extendedKeyUsage=$usage" "subjectAltName=$names" > "$issuer/extensions"
  openssl x509 -req -in "$issuer/$id.csr" -CA "$issuer/ca.crt" -CAkey "$issuer/ca.key" \
    -CAcreateserial -days 90 -extfile "$issuer/extensions" -out "$issuer/$id.crt"
  openssl pkcs12 -export -inkey "$issuer/$id.key" -in "$issuer/$id.crt" -certfile "$issuer/ca.crt" \
    -name "$id" -out "$id.p12" -passout env:UFT_PASSWORD
done
printf 'Store: %s/store  |  Identities: server, alice, bob\n' "$root"
