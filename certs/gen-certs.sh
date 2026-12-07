#!/usr/bin/env bash
# Generates a throwaway CA + a leaf cert for prod.just-dance.com, and writes
# jdpair/source/certs.h (what the pairing plugin embeds). Install the generated
# ca_cert.pem on the phone you'll pair with. Run from the repo root:  bash certs/gen-certs.sh
# Needs openssl (on Windows, use Git Bash which includes it).
set -e
cd "$(dirname "$0")"
openssl genrsa -out ca_key.pem 2048
openssl req -x509 -new -key ca_key.pem -sha256 -days 3650 -out ca_cert.pem -subj "/CN=JD Pairing CA/O=JDMO-JB"
openssl genrsa -out leaf_key.pem 2048
openssl req -new -key leaf_key.pem -out leaf.csr -subj "/CN=prod.just-dance.com/O=Ubisoft"
printf "subjectAltName=DNS:prod.just-dance.com,DNS:public-ubiservices.ubi.com\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in leaf.csr -CA ca_cert.pem -CAkey ca_key.pem -CAcreateserial -sha256 -days 3650 -out leaf_cert.pem -extfile ext.cnf
rm -f leaf.csr ext.cnf
# emit certs.h
OUT=../jdpair/source/certs.h
{
  echo "#ifndef CERTS_H"
  echo "#define CERTS_H"
  echo "static const char SRV_CERT_PEM[] ="
  while IFS= read -r l; do printf '    "%s\\n"\n' "$l"; done < leaf_cert.pem
  echo "    ;"
  echo "static const char SRV_KEY_PEM[] ="
  while IFS= read -r l; do printf '    "%s\\n"\n' "$l"; done < leaf_key.pem
  echo "    ;"
  echo "#endif"
} > "$OUT"
echo "Wrote $OUT"
echo "Install  certs/ca_cert.pem  on the phone you pair with (trust it as a CA)."
