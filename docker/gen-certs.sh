#!/bin/sh
# =============================================================================
# gen-certs.sh - LSFTP PKI bootstrap (design doc §4.1)
#
# Generates a self-signed root CA and CA-signed leaf certificates for the
# server and two clients, then packages them into PKCS#12 keystores plus a
# CA-only truststore for mutual TLS (mTLS).
#
# Runs under POSIX sh on alpine + openssl (no bashisms). Intended to be run
# once by the `ca` init service; idempotent - if a complete cert set already
# exists it is left untouched.
#
# Environment:
#   CERTS_DIR      Output directory (default: /certs)
#   CERT_PASSWORD  Password for every PKCS#12 store (default: changeit)
#                  NOTE: "changeit" is a COURSE DEMO default. In production
#                  you MUST set a strong CERT_PASSWORD.
#
# Outputs (in $CERTS_DIR):
#   ca-cert.pem / ca-key.pem            root CA (RSA 4096, CN=LSFTP-Root-CA)
#   server-cert.pem / server-key.pem    server leaf (RSA 2048, CN=server)
#   server-keystore.p12                 server key + cert chain (alias server)
#   client-a-cert.pem / client-a-key.pem
#   client-a-keystore.p12               client-a key + chain (alias client-a)
#   client-b-cert.pem / client-b-key.pem
#   client-b-keystore.p12               client-b key + chain (alias client-b)
#   truststore.p12                      CA cert only (alias lsftp-ca)
# =============================================================================
set -eu

CERTS_DIR="${CERTS_DIR:-/certs}"
# Course-demo default password. MUST be overridden in production.
CERT_PASSWORD="${CERT_PASSWORD:-changeit}"
CERT_DAYS=365

log() { printf '[gen-certs] %s\n' "$1"; }

mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

# --- Idempotency: skip when a complete set is already present ---------------
# Positional parameters hold the required file list (avoids word-splitting).
set -- ca-cert.pem ca-key.pem server-cert.pem server-key.pem \
    server-keystore.p12 client-a-cert.pem client-a-key.pem client-a-keystore.p12 \
    client-b-cert.pem client-b-key.pem client-b-keystore.p12 truststore.p12

all_present=1
for f do
    if [ ! -s "$f" ]; then
        all_present=0
        break
    fi
done

if [ "$all_present" -eq 1 ]; then
    log "Complete certificate set already present in $CERTS_DIR; skipping."
    ls -l "$CERTS_DIR"
    exit 0
fi

log "Generating LSFTP PKI in $CERTS_DIR (validity ${CERT_DAYS} days)."

# --- Root CA: RSA 4096, self-signed ----------------------------------------
if [ ! -s ca-key.pem ] || [ ! -s ca-cert.pem ]; then
    openssl req -x509 -newkey rsa:4096 -sha256 -nodes \
        -keyout ca-key.pem -out ca-cert.pem \
        -days "$CERT_DAYS" -subj "/CN=LSFTP-Root-CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
    log "Root CA created (CN=LSFTP-Root-CA)."
fi

# --- Helper: issue a CA-signed leaf cert -----------------------------------
# $1 = name (server|client-a|client-b), $2 = extra openssl ext config text
issue_leaf() {
    leaf_name="$1"
    leaf_ext="$2"

    openssl req -new -newkey rsa:2048 -sha256 -nodes \
        -keyout "${leaf_name}-key.pem" -out "${leaf_name}.csr" \
        -subj "/CN=${leaf_name}"

    # Write extension file (SAN etc.) then sign with the CA.
    printf '%s\n' "$leaf_ext" > "${leaf_name}.ext"
    openssl x509 -req -in "${leaf_name}.csr" \
        -CA ca-cert.pem -CAkey ca-key.pem -CAcreateserial \
        -out "${leaf_name}-cert.pem" -days "$CERT_DAYS" -sha256 \
        -extfile "${leaf_name}.ext"

    rm -f "${leaf_name}.csr" "${leaf_name}.ext"
    log "Leaf certificate issued: CN=${leaf_name}."
}

# --- Server leaf: SAN covers docker DNS name, localhost and loopback -------
server_ext="basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:server,DNS:localhost,IP:127.0.0.1"
issue_leaf "server" "$server_ext"

# --- Client leaves (mTLS client authentication) ----------------------------
client_ext="basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth"
issue_leaf "client-a" "$client_ext"
issue_leaf "client-b" "$client_ext"

# --- Helper: build a PKCS#12 keystore (key + leaf + CA chain) --------------
# $1 = name, $2 = alias
make_keystore() {
    ks_name="$1"
    ks_alias="$2"
    openssl pkcs12 -export \
        -in "${ks_name}-cert.pem" \
        -inkey "${ks_name}-key.pem" \
        -certfile ca-cert.pem \
        -out "${ks_name}-keystore.p12" \
        -name "$ks_alias" \
        -passout "pass:${CERT_PASSWORD}"
    log "Keystore built: ${ks_name}-keystore.p12 (alias ${ks_alias})."
}

make_keystore "server" "server"
make_keystore "client-a" "client-a"
make_keystore "client-b" "client-b"

# --- Truststore: CA certificate only (no private key) ----------------------
# IMPORTANT Java interop note: Java's PKCS12 KeyStore only exposes a cert as
# a trustedCertEntry when its bag carries the Oracle "trustedKeyUsage"
# attribute (OID 2.16.840.1.113894.746875.1.1). `openssl pkcs12 -export
# -nokeys` never writes that attribute, so such files load with ZERO entries
# in Java and mTLS trust would silently fail. We therefore assemble the
# truststore DER ourselves (pure POSIX sh), adding friendlyName=lsftp-ca and
# trustedKeyUsage=anyExtendedKeyUsage - exactly what `keytool -importcert`
# produces. The store holds only the public CA cert, so it needs no
# encryption/MAC; Java accepts a password-less PKCS12 and ignores the
# configured truststore password.
build_truststore() {
    ts_scratch="$CERTS_DIR/.truststore.tmp"
    mkdir -p "$ts_scratch"

    # Emit bytes given as decimal values (POSIX printf %b octal escapes).
    emit_bytes() {
        for b do
            printf '%b' "\\$(printf '%03o' "$b")"
        done
    }

    # Emit a DER length for content size $1 (up to 65535 bytes).
    emit_len() {
        if [ "$1" -lt 128 ]; then
            printf '%b' "\\$(printf '%03o' "$1")"
        elif [ "$1" -lt 256 ]; then
            printf '%b' "\\201\\$(printf '%03o' "$1")"
        elif [ "$1" -lt 65536 ]; then
            printf '%b' "\\202\\$(printf '%03o' "$(($1 / 256))")\\$(printf '%03o' "$(($1 % 256))")"
        else
            log "ERROR: truststore content too large"
            exit 1
        fi
    }

    # Wrap content file $2 with DER tag $1 (decimal) into output file $3.
    der_wrap() {
        dw_n=$(wc -c < "$2")
        dw_n=$((dw_n + 0))
        {
            printf '%b' "\\$(printf '%03o' "$1")"
            emit_len "$dw_n"
            cat "$2"
        } > "$3"
    }

    # Fixed OID encodings (TLV, decimal bytes).
    # pkcs7-data 1.2.840.113549.1.7.1
    oid_data()    { emit_bytes 6 9 42 134 72 134 247 13 1 7 1; }
    # certBag 1.2.840.113549.1.12.10.1.3
    oid_certbag() { emit_bytes 6 11 42 134 72 134 247 13 1 12 10 1 3; }
    # x509Certificate certType 1.2.840.113549.1.9.22.1
    oid_x509()    { emit_bytes 6 10 42 134 72 134 247 13 1 9 22 1; }
    # friendlyName 1.2.840.113549.1.9.14
    oid_fname()   { emit_bytes 6 9 42 134 72 134 247 13 1 9 20; }
    # Oracle trustedKeyUsage 2.16.840.1.113894.746875.1.1
    oid_tku()     { emit_bytes 6 12 96 134 72 1 134 249 102 173 202 123 1 1; }
    # anyExtendedKeyUsage 2.5.29.37.0
    oid_anyeku()  { emit_bytes 6 4 85 29 37 0; }

    # CA certificate in DER form.
    openssl x509 -in ca-cert.pem -outform DER -out "$ts_scratch/cert.der"

    # CertBag ::= SEQUENCE { certType OID, [0] EXPLICIT OCTET STRING cert }
    der_wrap 4 "$ts_scratch/cert.der" "$ts_scratch/cert.os"
    der_wrap 160 "$ts_scratch/cert.os" "$ts_scratch/cert.exp"
    { oid_x509; cat "$ts_scratch/cert.exp"; } > "$ts_scratch/certbag.body"
    der_wrap 48 "$ts_scratch/certbag.body" "$ts_scratch/certbag"
    der_wrap 160 "$ts_scratch/certbag" "$ts_scratch/bagvalue"

    # bagAttributes: friendlyName "lsftp-ca" (BMPString) + trustedKeyUsage.
    { emit_bytes 0 108 0 115 0 102 0 116 0 112 0 45 0 99 0 97; } > "$ts_scratch/name.bmp"
    der_wrap 30 "$ts_scratch/name.bmp" "$ts_scratch/name.bmpstr"
    der_wrap 49 "$ts_scratch/name.bmpstr" "$ts_scratch/name.set"
    { oid_fname; cat "$ts_scratch/name.set"; } > "$ts_scratch/fname.body"
    der_wrap 48 "$ts_scratch/fname.body" "$ts_scratch/fname.attr"

    { oid_anyeku; } > "$ts_scratch/anyeku"
    der_wrap 49 "$ts_scratch/anyeku" "$ts_scratch/tku.set"
    { oid_tku; cat "$ts_scratch/tku.set"; } > "$ts_scratch/tku.body"
    der_wrap 48 "$ts_scratch/tku.body" "$ts_scratch/tku.attr"

    { cat "$ts_scratch/fname.attr" "$ts_scratch/tku.attr"; } > "$ts_scratch/attrs.body"
    der_wrap 49 "$ts_scratch/attrs.body" "$ts_scratch/attrs"

    # SafeBag ::= SEQUENCE { bagId OID, [0] bagValue, bagAttributes SET }
    { oid_certbag; cat "$ts_scratch/bagvalue" "$ts_scratch/attrs"; } > "$ts_scratch/safebag.body"
    der_wrap 48 "$ts_scratch/safebag.body" "$ts_scratch/safebag"
    # SafeContents ::= SEQUENCE OF SafeBag
    der_wrap 48 "$ts_scratch/safebag" "$ts_scratch/safecontents"
    # Wrap SafeContents in an inner ContentInfo (pkcs7-data). Both Java and
    # OpenSSL expect the authSafe payload to be a SEQUENCE OF ContentInfo,
    # not raw SafeBags.
    der_wrap 4 "$ts_scratch/safecontents" "$ts_scratch/inner.os"
    der_wrap 160 "$ts_scratch/inner.os" "$ts_scratch/inner.exp"
    { oid_data; cat "$ts_scratch/inner.exp"; } > "$ts_scratch/inner.ci.body"
    der_wrap 48 "$ts_scratch/inner.ci.body" "$ts_scratch/inner.ci"
    der_wrap 48 "$ts_scratch/inner.ci" "$ts_scratch/ci.array"
    # authSafe ContentInfo ::= SEQUENCE { OID data, [0] OCTET STRING }
    der_wrap 4 "$ts_scratch/ci.array" "$ts_scratch/authsafe.os"
    der_wrap 160 "$ts_scratch/authsafe.os" "$ts_scratch/authsafe.exp"
    { oid_data; cat "$ts_scratch/authsafe.exp"; } > "$ts_scratch/contentinfo.body"
    der_wrap 48 "$ts_scratch/contentinfo.body" "$ts_scratch/contentinfo"
    # PFX ::= SEQUENCE { version INTEGER 3, authSafe ContentInfo } (no MAC)
    { emit_bytes 2 1 3; cat "$ts_scratch/contentinfo"; } > "$ts_scratch/pfx.body"
    der_wrap 48 "$ts_scratch/pfx.body" truststore.p12

    rm -rf "$ts_scratch"
    log "Truststore built: truststore.p12 (alias lsftp-ca, Java-compatible)."
}
build_truststore

# --- Permissions: private keys 600; stores/certs readable by service user --
# The server/client run as non-root uid 10001 and read the shared certs volume
# read-only, so .p12 and public certs must be world-readable; raw private keys
# stay owner-only.
chmod 600 ca-key.pem server-key.pem client-a-key.pem client-b-key.pem
chmod 644 ca-cert.pem server-cert.pem client-a-cert.pem client-b-cert.pem
chmod 644 server-keystore.p12 client-a-keystore.p12 client-b-keystore.p12 truststore.p12

# --- Self-verification ------------------------------------------------------
log "Verifying certificate chain..."
openssl verify -CAfile ca-cert.pem server-cert.pem
openssl verify -CAfile ca-cert.pem client-a-cert.pem
openssl verify -CAfile ca-cert.pem client-b-cert.pem

log "Verifying PKCS#12 stores are readable..."
for ks in server-keystore.p12 client-a-keystore.p12 client-b-keystore.p12; do
    openssl pkcs12 -info -in "$ks" -passin "pass:${CERT_PASSWORD}" -noout >/dev/null
    log "  OK: $ks"
done
# Truststore has no MAC (public CA cert only); skip MAC verification.
openssl pkcs12 -info -in truststore.p12 -nokeys -nomacver \
    -passin "pass:${CERT_PASSWORD}" -noout >/dev/null
log "  OK: truststore.p12"

# Clean up CA serial file (not needed at runtime).
rm -f ca-cert.srl

log "Done. Generated files:"
ls -l "$CERTS_DIR"