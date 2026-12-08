#!/bin/sh
# Regenerates the test fixtures in this folder. Needs OpenSSL 3+ and the MSVC
# linker, so run it on Windows. The keys and certificates are for tests only
# and sign nothing real.
#   sh make.sh            everything
#   sh make.sh minisign   only the Minisign fixtures (needs only mise's minisign)
#   sh make.sh oidc       only the OIDC fixtures (needs only OpenSSL)
#   sh make.sh tlog       only tlog.json (needs only Go)
# tlog-endorse.note is the other way round: endorse signs it and Go checks
# it. To make it again, run from the repository's root
#   ENDORSE_WRITE_FIXTURES=1 cargo test -p endorse-core --test tlog
# then `sh make.sh tlog`, which fails if Go doesn't open it.
set -eu
# Git Bash would otherwise rewrite "/CN=..." and linker options as paths.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Native Windows programs need a Windows path to the temporary folder.
if command -v cygpath > /dev/null; then tmpw=$(cygpath -m "$tmp"); else tmpw=$tmp; fi

# --- Minisign: two key pairs, one with the password "test-password" and one
# unencrypted (-W), a small message, and signatures over it made by the
# reference minisign (pinned in mise.toml) with fixed comments, which endorse
# must reproduce byte for byte. minisign reads passwords from standard input
# when it isn't a terminal. These are made at the end of a full run, or alone
# with `sh make.sh minisign`, which leaves every other fixture as it is. ---
minisign_fixtures() {
    printf 'test-password\ntest-password\n' |
        mise exec -- minisign -G -f -p minisign.pub -s minisign.key
    mise exec -- minisign -G -f -W -p minisign-nopw.pub -s minisign-nopw.key
    printf 'endorse minisign test message\n' > minisign-message.txt
    trusted=$(printf 'timestamp:1700000000\tfile:minisign-message.txt\thashed')
    printf 'test-password\n' |
        mise exec -- minisign -S -s minisign.key -m minisign-message.txt \
            -x minisign-message.txt.minisig -c "endorse test signature" -t "$trusted"
    mise exec -- minisign -S -s minisign-nopw.key -m minisign-message.txt \
        -x minisign-message-nopw.txt.minisig -c "endorse test signature" -t "$trusted"
    # On Windows minisign ends its lines with CRLF; the fixtures keep LF, as
    # minisign writes elsewhere and endorse writes everywhere. minisign reads
    # both, as the checks below show.
    for f in minisign.key minisign.pub minisign-nopw.key minisign-nopw.pub \
        minisign-message.txt.minisig minisign-message-nopw.txt.minisig; do
        tr -d '\r' < "$f" > "$tmp/lf" && cat "$tmp/lf" > "$f"
    done
    mise exec -- minisign -V -p minisign.pub -m minisign-message.txt -x minisign-message.txt.minisig
    mise exec -- minisign -V -p minisign-nopw.pub -m minisign-message.txt \
        -x minisign-message-nopw.txt.minisig
}
if [ "${1:-}" = minisign ]; then
    minisign_fixtures
    exit 0
fi

# --- OIDC: an RSA 2048 key and a P-256 key, the key set an issuer would
# publish for them (oidc-jwks.json), and one token signed by each, as a
# GitHub Actions job's ID token looks. OpenSSL signs; the shell only joins
# base64url parts, so the tokens come from a tool endorse didn't write.
# Made at the end of a full run, or alone with `sh make.sh oidc`. ---
b64url() {
    openssl base64 -A | tr '+/' '-_' | tr -d '='
}
# Bytes `skip` to `skip + count` of a file.
bytes() {
    dd if="$1" bs=1 skip="$2" count="$3" 2> /dev/null
}
# The unsigned byte at `offset` in a file, in decimal.
byte_at() {
    bytes "$1" "$2" 1 | od -An -tu1 | tr -d ' \n'
}
# One INTEGER of an ECDSA signature as exactly 32 bytes: DER drops leading
# zero bytes and adds one before a high bit, JWS wants a fixed width.
ec_scalar() {
    len=$(byte_at "$1" $(($2 + 1)))
    start=$(($2 + 2))
    while [ "$len" -gt 32 ]; do
        [ "$(byte_at "$1" "$start")" = 0 ] || { echo "bad ECDSA signature" >&2; exit 1; }
        start=$((start + 1))
        len=$((len - 1))
    done
    if [ "$len" -lt 32 ]; then
        dd if=/dev/zero bs=1 count=$((32 - len)) 2> /dev/null
    fi
    bytes "$1" "$start" "$len"
}
oidc_fixtures() {
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out oidc-rsa.key 2> /dev/null
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out oidc-ec.key 2> /dev/null
    openssl pkey -in oidc-rsa.key -pubout -outform DER -out "$tmpw/rsa.der"
    openssl pkey -in oidc-ec.key -pubout -outform DER -out "$tmpw/ec.der"
    # Both SubjectPublicKeyInfos have a fixed layout at these sizes: a
    # 2048-bit modulus (with its leading zero byte) and exponent 65537, and
    # an uncompressed P-256 point.
    [ "$(wc -c < "$tmp/rsa.der" | tr -d ' ')" = 294 ] || { echo "unexpected RSA key layout" >&2; exit 1; }
    [ "$(bytes "$tmp/rsa.der" 291 3 | b64url)" = AQAB ] || { echo "unexpected RSA exponent" >&2; exit 1; }
    [ "$(wc -c < "$tmp/ec.der" | tr -d ' ')" = 91 ] || { echo "unexpected EC key layout" >&2; exit 1; }
    n=$(bytes "$tmp/rsa.der" 33 256 | b64url)
    x=$(bytes "$tmp/ec.der" 27 32 | b64url)
    y=$(bytes "$tmp/ec.der" 59 32 | b64url)
    printf '{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"oidc-rsa","n":"%s","e":"AQAB"},{"kty":"EC","use":"sig","alg":"ES256","kid":"oidc-ec","crv":"P-256","x":"%s","y":"%s"}]}\n' \
        "$n" "$x" "$y" > oidc-jwks.json
    payload=$(printf '%s' '{"iss":"https://issuer.example","aud":"https://sign.example.com","sub":"repo:example/app:ref:refs/tags/v1.0.0","repository_id":"812345678","repository_owner_id":"1234567","ref":"refs/tags/v1.0.0","environment":"release","iat":1700000000,"nbf":1700000000,"exp":4102444800}' | b64url)

    header=$(printf '%s' '{"alg":"RS256","kid":"oidc-rsa","typ":"JWT"}' | b64url)
    printf '%s' "$header.$payload" > "$tmp/input"
    openssl dgst -sha256 -sign oidc-rsa.key -out "$tmpw/rsa.sig" "$tmpw/input"
    openssl dgst -sha256 -verify "$tmpw/rsa.der" -keyform DER -signature "$tmpw/rsa.sig" "$tmpw/input"
    printf '%s.%s\n' "$header.$payload" "$(b64url < "$tmp/rsa.sig")" > oidc-rs256.jwt

    header=$(printf '%s' '{"alg":"ES256","kid":"oidc-ec","typ":"JWT"}' | b64url)
    printf '%s' "$header.$payload" > "$tmp/input"
    openssl dgst -sha256 -sign oidc-ec.key -out "$tmpw/ec.sig" "$tmpw/input"
    openssl dgst -sha256 -verify "$tmpw/ec.der" -keyform DER -signature "$tmpw/ec.sig" "$tmpw/input"
    # OpenSSL writes ECDSA-Sig-Value { r INTEGER, s INTEGER } in DER, short
    # form lengths at this size; JWS wants r and s side by side.
    [ "$(byte_at "$tmp/ec.sig" 0)" = 48 ] && [ "$(byte_at "$tmp/ec.sig" 2)" = 2 ] ||
        { echo "bad ECDSA signature" >&2; exit 1; }
    s_at=$((4 + $(byte_at "$tmp/ec.sig" 3)))
    [ "$(byte_at "$tmp/ec.sig" "$s_at")" = 2 ] || { echo "bad ECDSA signature" >&2; exit 1; }
    { ec_scalar "$tmp/ec.sig" 2; ec_scalar "$tmp/ec.sig" "$s_at"; } > "$tmp/ec.raw"
    [ "$(wc -c < "$tmp/ec.raw" | tr -d ' ')" = 64 ] || { echo "bad ECDSA signature" >&2; exit 1; }
    printf '%s.%s\n' "$header.$payload" "$(b64url < "$tmp/ec.raw")" > oidc-es256.jwt
}
if [ "${1:-}" = oidc ]; then
    oidc_fixtures
    exit 0
fi

# --- tlog: Merkle tree roots and proofs over 1000 small entries, and a
# checkpoint signed with a test key, all made by Go's golang.org/x/mod/sumdb
# (the program and its pinned modules are in tlog/), so endorse's tree and
# notes are checked against code it didn't write. The same checkpoint is
# also signed with an ML-DSA-44 test key by filippo.io/torchwood, and
# endorse's own tlog-endorse.note is opened with both keys. Made at the end
# of a full run, or alone with `sh make.sh tlog`. ---
tlog_fixtures() {
    (cd tlog && go run . ../tlog.json ../tlog-endorse.note)
}
if [ "${1:-}" = tlog ]; then
    tlog_fixtures
    exit 0
fi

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

# The same as a 32-bit (PE32) file, whose optional header is laid out
# differently. Needs the i686-pc-windows-msvc target (in mise.toml). The
# entry point is extern "C" here, so its symbol is plain `_entry`.
sed 's/extern "system"/extern "C"/' "$tmp/tiny.rs" > "$tmp/tiny32.rs"
rustc --edition 2024 --target i686-pc-windows-msvc -C panic=abort -C opt-level=z \
    -C link-arg=/ENTRY:entry -C link-arg=/SUBSYSTEM:CONSOLE -C link-arg=/NODEFAULTLIB \
    -C link-arg=/SAFESEH:NO -C link-arg=/Brepro -C debuginfo=0 -o tiny-i686.exe "$tmpw/tiny32.rs"
rm -f tiny-i686.pdb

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

# Encrypted PEM keys with the password "test-password": PKCS#8 with PBES2
# (PBKDF2 and AES-256, PBKDF2 and 3DES, scrypt and AES), and OpenSSL's old
# "Proc-Type" encryption, which endorse refuses with a hint.
openssl pkcs8 -topk8 -in leaf.key -v2 aes-256-cbc -v2prf hmacWithSHA256 \
    -passout pass:test-password -out leaf-aes.key
openssl pkcs8 -topk8 -in leaf.key -v2 des3 -passout pass:test-password -out leaf-3des.key
openssl pkcs8 -topk8 -in ec256.key -scrypt -passout pass:test-password -out ec256-scrypt.key
openssl rsa -in leaf.key -aes128 -traditional -passout pass:test-password \
    -out leaf-legacy.key 2> /dev/null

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

# --- A small MSI made by Windows Installer itself: two tables, a binary
# stream over 4096 bytes (outside the mini stream) and summary information.
# Not installable. Regenerating it changes its digest, so update
# SIGNTOOL_DIGEST in tests/msi_signing.rs from `signtool verify /v` on a copy
# signed by signtool. ---
cat > "$tmp/make-msi.ps1" <<'PS1'
param([Parameter(Mandatory)] [string] $Out)
# A small MSI database made by Windows Installer itself: a few tables, rows,
# a binary stream and summary information. Not installable; it is for
# hashing and signing tests only.
$ErrorActionPreference = 'Stop'
if (Test-Path $Out) { Remove-Item $Out }
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.OpenDatabase($Out, 3) # msiOpenDatabaseModeCreate
function Run([string] $sql) {
    $view = $db.OpenView($sql)
    $view.Execute()
    $view.Close()
}
Run "CREATE TABLE ``Property`` (``Property`` CHAR(72) NOT NULL, ``Value`` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY ``Property``)"
Run "INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('ProductName', 'endorse test')"
Run "INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('ProductVersion', '1.0.0')"
Run "INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('Manufacturer', 'endorse tests')"
Run "CREATE TABLE ``Binary`` (``Name`` CHAR(72) NOT NULL, ``Data`` OBJECT NOT NULL PRIMARY KEY ``Name``)"
# A binary stream big enough to leave the mini stream (over 4096 bytes).
$blob = Join-Path ([IO.Path]::GetTempPath()) "endorse-msi-blob-$PID.bin"
$bytes = [byte[]]::new(10000)
for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [byte](($i * 7) % 251) }
[IO.File]::WriteAllBytes($blob, $bytes)
$view = $db.OpenView("INSERT INTO ``Binary`` (``Name``, ``Data``) VALUES (?, ?)")
$rec = $installer.CreateRecord(2)
$rec.StringData(1) = 'Blob'
$rec.SetStream(2, $blob)
$view.Execute($rec)
$view.Close()
Remove-Item $blob
$info = $db.SummaryInformation(6)
$info.Property(2) = 'endorse test'          # title
$info.Property(7) = 'x64;1033'              # template
$info.Property(9) = '{6D2E7E43-1F3A-4C9B-9E57-3F0C2A7B5D11}' # revision (package code)
$info.Property(14) = 200                    # page count (schema)
$info.Property(15) = 2                      # word count: compressed
$info.Persist()
$db.Commit()
[void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
PS1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$tmpw/make-msi.ps1" -Out "$(cygpath -w "$PWD")\test.msi"

# Last, so a full run makes them too.
minisign_fixtures
oidc_fixtures
tlog_fixtures
