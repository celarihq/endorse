#!/bin/sh
# Regenerates the test fixtures in this folder. Needs OpenSSL 3+ and the MSVC
# linker, so run it on Windows. The keys and certificates are for tests only
# and sign nothing real.
#   sh make.sh
set -eu
# Git Bash would otherwise rewrite "/CN=..." and linker options as paths.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Native Windows programs need a Windows path to the temporary folder.
if command -v cygpath > /dev/null; then tmpw=$(cygpath -m "$tmp"); else tmpw=$tmp; fi

# --- A tiny Windows executable: no_std, no C runtime, one function and one
# read-only string. Built with the project's own Rust and the MSVC linker. ---
cat > "$tmp/tiny.rs" <<'RS'
#![no_std]
#![no_main]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
static MESSAGE: &[u8] = b"endorse test executable";
#[unsafe(no_mangle)]
pub extern "system" fn entry() -> i32 {
    i32::from(MESSAGE[0]) - i32::from(b'e')
}
RS
rustc --edition 2024 --target x86_64-pc-windows-msvc -C panic=abort -C opt-level=z \
    -C link-arg=/ENTRY:entry -C link-arg=/SUBSYSTEM:CONSOLE -C link-arg=/NODEFAULTLIB \
    -C link-arg=/Brepro -C debuginfo=0 -o tiny-x86_64.exe "$tmpw/tiny.rs"
rm -f tiny-x86_64.pdb

# --- A three-level test PKI: root CA, intermediate CA, code-signing leaf. ---
days=36500
cat > "$tmp/ext.cnf" <<'CNF'
[root]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[intermediate]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[leaf]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF
cnf="$tmpw/ext.cnf"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmpw/root.key" 2> /dev/null
openssl req -x509 -new -key "$tmpw/root.key" -subj "/CN=endorse Test Root CA" -days $days \
    -sha256 -extensions root -config "$cnf" -out root.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmpw/int.key" 2> /dev/null
openssl req -new -key "$tmpw/int.key" -subj "/CN=endorse Test Intermediate CA" -out "$tmpw/int.csr"
openssl x509 -req -in "$tmpw/int.csr" -CA root.pem -CAkey "$tmpw/root.key" -set_serial 0x1001 \
    -days $days -sha256 -extfile "$cnf" -extensions intermediate -out intermediate.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out leaf.key 2> /dev/null
openssl rsa -in leaf.key -traditional -out leaf-pkcs1.key 2> /dev/null
openssl req -new -key leaf.key -subj "/CN=endorse Test Signer/O=endorse tests" -out "$tmpw/leaf.csr"
openssl x509 -req -in "$tmpw/leaf.csr" -CA intermediate.pem -CAkey "$tmpw/int.key" -set_serial 0x2002 \
    -days $days -sha256 -extfile "$cnf" -extensions leaf -out leaf.pem
cat leaf.pem intermediate.pem > chain.pem

# PFX files with the password "test-password": modern (AES-256, PBKDF2,
# SHA-256 MAC) and legacy (3DES, SHA-1 MAC), as older Windows exports are.
openssl pkcs12 -export -inkey leaf.key -in leaf.pem -certfile intermediate.pem \
    -name "endorse test" -passout pass:test-password -out leaf-aes.pfx
openssl pkcs12 -export -inkey leaf.key -in leaf.pem -certfile intermediate.pem \
    -name "endorse test" -passout pass:test-password \
    -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 -out leaf-3des.pfx

# A self-signed TLS server certificate (EKU serverAuth only), which must be
# refused for code signing.
openssl req -x509 -newkey rsa:2048 -nodes -keyout tls.key -subj "/CN=endorse Test TLS" -days $days \
    -sha256 -addext "extendedKeyUsage = serverAuth" -out tls.pem 2> /dev/null

# A self-signed timestamp server certificate (EKU timeStamping, critical, as
# RFC 3161 requires) for the fake timestamp server in the tests.
openssl req -x509 -newkey rsa:2048 -nodes -keyout tsa.key -subj "/CN=endorse Test TSA" -days $days \
    -sha256 -addext "extendedKeyUsage = critical, timeStamping" \
    -addext "keyUsage = critical, digitalSignature" -out tsa.pem 2> /dev/null

# --- An EC test chain, separate from the RSA one so its fixtures stay as
# they are: an EC root, and P-256 and P-384 code-signing leaves. ---
cat > "$tmp/ec.cnf" <<'CNF'
[root]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$tmpw/ec-root.key" 2> /dev/null
openssl req -x509 -new -key "$tmpw/ec-root.key" -subj "/CN=endorse Test EC Root" -days $days \
    -sha384 -extensions root -config "$tmpw/ec.cnf" -out ec-root.pem
for curve in 256 384; do
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-$curve -out ec$curve.key 2> /dev/null
    openssl req -new -key ec$curve.key -subj "/CN=endorse Test EC$curve Signer/O=endorse tests" -out "$tmpw/ec$curve.csr"
    openssl x509 -req -in "$tmpw/ec$curve.csr" -CA ec-root.pem -CAkey "$tmpw/ec-root.key" -set_serial 0x30$curve \
        -days $days -sha384 -extfile "$tmpw/ec.cnf" -extensions leaf -out ec$curve.pem
    openssl pkcs12 -export -inkey ec$curve.key -in ec$curve.pem -name "endorse ec$curve" \
        -passout pass:test-password -out ec$curve.pfx
done
openssl ec -in ec256.key -out ec256-sec1.key 2> /dev/null

# --- AIA: certificates that point to their issuers, for fetching missing
# intermediates. An RSA root, a P-384 intermediate whose AIA points to the
# root, and an RSA leaf whose AIA points to the intermediate, so both RSA and
# ECDSA certificate signatures get checked. The URLs are under ca.test,
# which the tests serve themselves. The impostor has the intermediate's name
# but its own key, so it can't have issued the leaf. ---
cat > "$tmp/aia.cnf" <<'CNF'
[root]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[intermediate]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
authorityInfoAccess = caIssuers;URI:http://ca.test/aia-root.cer
[leaf]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
authorityInfoAccess = OCSP;URI:http://ocsp.ca.test, caIssuers;URI:http://ca.test/aia-intermediate.cer
CNF
aia="$tmpw/aia.cnf"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmpw/aia-root.key" 2> /dev/null
openssl req -x509 -new -key "$tmpw/aia-root.key" -subj "/CN=endorse AIA Test Root" -days $days \
    -sha256 -extensions root -config "$aia" -out aia-root.pem
for who in intermediate impostor; do
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$tmpw/aia-$who.key" 2> /dev/null
    openssl req -new -key "$tmpw/aia-$who.key" -subj "/CN=endorse AIA Test Intermediate" -out "$tmpw/aia-$who.csr"
done
openssl x509 -req -in "$tmpw/aia-intermediate.csr" -CA aia-root.pem -CAkey "$tmpw/aia-root.key" \
    -set_serial 0x4001 -days $days -sha256 -extfile "$aia" -extensions intermediate -out aia-intermediate.pem
openssl x509 -req -in "$tmpw/aia-impostor.csr" -CA aia-root.pem -CAkey "$tmpw/aia-root.key" \
    -set_serial 0x4002 -days $days -sha256 -extfile "$aia" -extensions intermediate -out aia-impostor.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out aia-leaf.key 2> /dev/null
openssl req -new -key aia-leaf.key -subj "/CN=endorse AIA Test Signer/O=endorse tests" -out "$tmpw/aia-leaf.csr"
openssl x509 -req -in "$tmpw/aia-leaf.csr" -CA aia-intermediate.pem -CAkey "$tmpw/aia-intermediate.key" \
    -set_serial 0x4003 -days $days -sha384 -extfile "$aia" -extensions leaf -out aia-leaf.pem
