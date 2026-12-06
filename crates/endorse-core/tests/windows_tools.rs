//! Checks our signatures with Microsoft's own tools: signtool, PowerShell's
//! Get-AuthenticodeSignature and imagehlp's checksum. Windows only; the
//! signtool tests are skipped when the Windows SDK isn't installed.
//!
//! The test root CA isn't trusted on the machine, so a correct signature
//! ends in CERT_E_CHAINING (0x800B010A), exactly as signtool's own signature
//! with the same key does. Any other error means something is wrong.
#![cfg(windows)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use endorse_core::authenticode::SignOptions;
use endorse_core::backend::RustCrypto;
use endorse_core::file_key::FileKey;
use endorse_core::{DigestAlgorithm, pe};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const UNTRUSTED_ROOT: &str = "0x800B010A";
const BAD_DIGEST: &str = "0x80096010";

fn fixture(name: &str) -> PathBuf {
    Path::new(FIXTURES).join(name)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("endorse-win-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The newest x64 signtool from the Windows SDK, if installed.
fn signtool() -> Option<PathBuf> {
    let base = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut found: Vec<PathBuf> = fs::read_dir(base)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path().join(r"x64\signtool.exe")))
        .filter(|p| p.exists())
        .collect();
    found.sort();
    found.pop()
}

/// Runs `signtool verify /pa /v` and returns (hash line value, error code or "OK").
fn verify(signtool: &Path, file: &Path) -> (String, String) {
    let out = Command::new(signtool)
        .args(["verify", "/pa", "/v"])
        .arg(file)
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    let hash = text
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("Hash of file ")
                .and_then(|r| r.split(": ").nth(1))
        })
        .unwrap_or("")
        .trim()
        .to_string();
    let code = if out.status.success() {
        "OK".to_string()
    } else {
        text.split("error: ")
            .nth(1)
            .map(|r| r.split_whitespace().next().unwrap_or("").to_string())
            .unwrap_or_else(|| {
                text.lines()
                    .find(|l| l.contains("SignTool Error"))
                    .unwrap_or("?")
                    .to_string()
            })
    };
    (hash, code)
}

fn powershell(script: &str) -> String {
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("PowerShell runs");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn sign(src: &Path, out: &Path, alg: DigestAlgorithm, key: &FileKey) {
    let options = SignOptions {
        description: Some("endorse test".into()),
        url: Some("https://example.com/".into()),
        timestamp_digest: None,
    };
    pe::sign_file::<RustCrypto>(src, out, alg, key, &options, None).unwrap();
}

fn pem_key() -> FileKey {
    FileKey::from_pem(
        &fs::read_to_string(fixture("leaf.key")).unwrap(),
        &fs::read_to_string(fixture("chain.pem")).unwrap(),
    )
    .unwrap()
}

#[test]
fn signtool_accepts_our_signatures() {
    let Some(signtool) = signtool() else {
        eprintln!("skipped: no signtool (Windows SDK) installed");
        return;
    };
    let dir = scratch("signtool");
    let pfx = FileKey::from_pfx(
        &fs::read(fixture("leaf-3des.pfx")).unwrap(),
        "test-password",
    )
    .unwrap();
    for (name, alg, key) in [
        ("sha256.exe", DigestAlgorithm::Sha256, &pem_key()),
        ("sha384.exe", DigestAlgorithm::Sha384, &pfx),
        ("sha512.exe", DigestAlgorithm::Sha512, &pem_key()),
    ] {
        let out = dir.join(name);
        sign(&fixture("tiny-x86_64.exe"), &out, alg, key);
        let (hash, code) = verify(&signtool, &out);
        assert_eq!(
            code, UNTRUSTED_ROOT,
            "{name}: only the untrusted test root may fail"
        );
        let mut f = fs::File::open(&out).unwrap();
        let layout = pe::read_layout(&mut f).unwrap();
        let ours: String = pe::scan::<RustCrypto>(&mut f, &layout, alg)
            .unwrap()
            .digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        assert_eq!(hash, ours, "{name}: signtool's hash of file");
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn signtool_rejects_tampering() {
    let Some(signtool) = signtool() else {
        eprintln!("skipped: no signtool (Windows SDK) installed");
        return;
    };
    let dir = scratch("tamper");
    let out = dir.join("tampered.exe");
    sign(
        &fixture("tiny-x86_64.exe"),
        &out,
        DigestAlgorithm::Sha256,
        &pem_key(),
    );
    let mut bytes = fs::read(&out).unwrap();
    bytes[1024] ^= 0xff; // inside the image, not the signature
    fs::write(&out, bytes).unwrap();
    assert_eq!(verify(&signtool, &out).1, BAD_DIGEST);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn powershell_and_imagehlp_agree() {
    let dir = scratch("ps");
    let out = dir.join("signed.exe");
    // Odd length, so the padding path is exercised too.
    let mut bytes = fs::read(fixture("tiny-x86_64.exe")).unwrap();
    bytes.extend_from_slice(&[1, 2, 3]);
    let src = dir.join("overlay.exe");
    fs::write(&src, bytes).unwrap();
    sign(&src, &out, DigestAlgorithm::Sha256, &pem_key());
    let path = out.display().to_string().replace('\'', "''");

    let status = powershell(&format!(
        "$s = Get-AuthenticodeSignature -LiteralPath '{path}'; \"$($s.Status)|$($s.SignerCertificate.Subject)\""
    ));
    // Not HashMismatch or NotSigned: the chain is all that's missing.
    assert_eq!(
        status,
        "UnknownError|O=endorse tests, CN=endorse Test Signer"
    );

    let checksums = powershell(&format!(
        "Add-Type -Namespace W -Name Ih -MemberDefinition '[DllImport(\"imagehlp.dll\", CharSet=CharSet.Unicode)] \
         public static extern uint MapFileAndCheckSumW(string f, out uint h, out uint c);'; \
         $h = 0; $c = 0; [void][W.Ih]::MapFileAndCheckSumW('{path}', [ref]$h, [ref]$c); \"$h|$c\""
    ));
    let (header, computed) = checksums.split_once('|').expect("two numbers");
    assert_eq!(header, computed, "header checksum matches imagehlp's");
    assert_ne!(header, "0");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn windows_reads_our_timestamp() {
    use common::{FakeTsa, Fault, Servers};
    use endorse_core::timestamp::Rfc3161;
    let dir = scratch("ts");
    let out = dir.join("stamped.exe");
    let tsa = Rfc3161::<RustCrypto, _>::new(
        vec!["fake://0".into()],
        Servers(vec![FakeTsa::new(Fault::None)]),
    );
    pe::sign_file::<RustCrypto>(
        &fixture("tiny-x86_64.exe"),
        &out,
        DigestAlgorithm::Sha256,
        &pem_key(),
        &SignOptions::default(),
        Some(&tsa),
    )
    .unwrap();
    let path = out.display().to_string().replace('\'', "''");
    let stamper = powershell(&format!(
        "$s = Get-AuthenticodeSignature -LiteralPath '{path}'; \"$($s.Status)|$($s.TimeStamperCertificate.Subject)\""
    ));
    assert_eq!(stamper, "UnknownError|CN=endorse Test TSA");
    if let Some(signtool) = signtool() {
        let out_path = out.clone();
        let out = Command::new(&signtool)
            .args(["verify", "/pa", "/v"])
            .arg(&out)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        // signtool parses the timestamp and finds only that the test TSA's
        // self-signed certificate isn't trusted (CERT_TRUST_IS_UNTRUSTED_ROOT);
        // it prints "The signature is timestamped" only for a trusted one.
        // A malformed token would say "is not timestamped" or fail to decode.
        assert!(
            text.contains("An error has been found with the timestamp"),
            "{text}"
        );
        assert!(text.contains("dwErrorStatus: 0x00000020"), "{text}");
        assert!(!text.contains("not timestamped"), "{text}");
        assert_eq!(verify(&signtool, &out_path).1, UNTRUSTED_ROOT);
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn timestamping_a_file_signtool_signed() {
    use common::{FakeTsa, Fault, Servers};
    use endorse_core::timestamp::Rfc3161;
    let Some(signtool) = signtool() else {
        eprintln!("skipped: no signtool (Windows SDK) installed");
        return;
    };
    let dir = scratch("signtool-restamp");
    let file = dir.join("by-signtool.exe");
    fs::copy(fixture("tiny-x86_64.exe"), &file).unwrap();
    let status = Command::new(&signtool)
        .args(["sign", "/q", "/fd", "sha256", "/f"])
        .arg(fixture("leaf-aes.pfx"))
        .args(["/p", "test-password"])
        .arg(&file)
        .status()
        .unwrap();
    assert!(status.success(), "signtool sign");
    let (hash_before, _) = verify(&signtool, &file);

    let tsa = Rfc3161::<RustCrypto, _>::new(
        vec!["fake://0".into()],
        Servers(vec![FakeTsa::new(Fault::None)]),
    );
    pe::timestamp_file::<RustCrypto>(&file, &file, &tsa, None).unwrap();

    let (hash_after, code) = verify(&signtool, &file);
    assert_eq!(hash_after, hash_before, "the signed content is unchanged");
    assert_eq!(code, UNTRUSTED_ROOT, "only the test roots are untrusted");
    let path = file.display().to_string().replace('\'', "''");
    let stamper = powershell(&format!(
        "$s = Get-AuthenticodeSignature -LiteralPath '{path}'; \"$($s.Status)|$($s.SignerCertificate.Subject)|$($s.TimeStamperCertificate.Subject)\""
    ));
    assert_eq!(
        stamper,
        "UnknownError|O=endorse tests, CN=endorse Test Signer|CN=endorse Test TSA"
    );
    let _ = fs::remove_dir_all(dir);
}

/// The SignerInfo's signatureAlgorithm, as raw DER, from a signed file.
fn signer_signature_algorithm(file: &Path) -> Vec<u8> {
    use endorse_core::asn1::{Reader, read_single, read_tlv};
    let bytes = fs::read(file).unwrap();
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let dir = pe + 24 + 112 + 32;
    let table = u32::from_le_bytes(bytes[dir..dir + 4].try_into().unwrap()) as usize;
    let pkcs7 = read_tlv(&bytes[table + 8..]).unwrap().0;
    let mut r = Reader::new(pkcs7.content);
    r.any().unwrap();
    let sd = read_single(r.any().unwrap().content).unwrap();
    let mut r = Reader::new(sd.content);
    let mut last = None;
    while !r.is_empty() {
        last = Some(r.any().unwrap());
    }
    let signer = Reader::new(last.unwrap().content).any().unwrap();
    let mut s = Reader::new(signer.content);
    for _ in 0..4 {
        s.any().unwrap(); // version, sid, digestAlgorithm, signedAttrs
    }
    s.any().unwrap().encoded.to_vec()
}

#[test]
fn ec_signatures_match_signtool() {
    let Some(signtool) = signtool() else {
        eprintln!("skipped: no signtool (Windows SDK) installed");
        return;
    };
    let dir = scratch("ec");
    for (curve, digest) in [
        ("256", DigestAlgorithm::Sha256),
        ("384", DigestAlgorithm::Sha384),
    ] {
        let key = FileKey::from_pfx(
            &fs::read(fixture(&format!("ec{curve}.pfx"))).unwrap(),
            "test-password",
        )
        .unwrap();
        let ours = dir.join(format!("ours-ec{curve}.exe"));
        sign(&fixture("tiny-x86_64.exe"), &ours, digest, &key);
        let (hash, code) = verify(&signtool, &ours);
        assert_eq!(
            code, UNTRUSTED_ROOT,
            "ec{curve}: only the untrusted test root may fail"
        );
        assert!(!hash.is_empty(), "ec{curve}: signtool read the signature");

        let theirs = dir.join(format!("signtool-ec{curve}.exe"));
        fs::copy(fixture("tiny-x86_64.exe"), &theirs).unwrap();
        let fd = if curve == "256" { "sha256" } else { "sha384" };
        let status = Command::new(&signtool)
            .args(["sign", "/q", "/fd", fd, "/f"])
            .arg(fixture(&format!("ec{curve}.pfx")))
            .args(["/p", "test-password"])
            .arg(&theirs)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            verify(&signtool, &theirs).0,
            hash,
            "ec{curve}: same file hash as signtool"
        );
        assert_eq!(
            signer_signature_algorithm(&ours),
            signer_signature_algorithm(&theirs),
            "ec{curve}: signatureAlgorithm written as signtool writes it"
        );

        let path = ours.display().to_string().replace('\'', "''");
        let status = powershell(&format!(
            "$s = Get-AuthenticodeSignature -LiteralPath '{path}'; \"$($s.Status)|$($s.SignerCertificate.Subject)\""
        ));
        assert_eq!(
            status,
            format!("UnknownError|O=endorse tests, CN=endorse Test EC{curve} Signer")
        );
    }
    let _ = fs::remove_dir_all(dir);
}

/// What PowerShell says about a file's signature: status and signer.
#[cfg(feature = "msi")]
fn powershell_status(file: &Path) -> String {
    let path = file.display().to_string().replace('\'', "''");
    powershell(&format!(
        "$s = Get-AuthenticodeSignature -LiteralPath '{path}'; \"$($s.Status)|$($s.SignerCertificate.Subject)\""
    ))
}

#[cfg(feature = "msi")]
fn sign_msi(src: &Path, out: &Path, alg: DigestAlgorithm, key: &FileKey) {
    endorse_core::msi::sign_file::<RustCrypto>(src, out, alg, key, &SignOptions::default(), None)
        .unwrap();
}

#[cfg(feature = "msi")]
#[test]
fn signtool_accepts_our_msi_signatures() {
    let Some(signtool) = signtool() else {
        eprintln!("skipped: no signtool (Windows SDK) installed");
        return;
    };
    let dir = scratch("msi");
    let pfx = FileKey::from_pfx(
        &fs::read(fixture("leaf-3des.pfx")).unwrap(),
        "test-password",
    )
    .unwrap();
    let ec = FileKey::from_pfx(&fs::read(fixture("ec384.pfx")).unwrap(), "test-password").unwrap();
    for (name, alg, key) in [
        ("sha256.msi", DigestAlgorithm::Sha256, &pem_key()),
        ("sha384.msi", DigestAlgorithm::Sha384, &pfx),
        ("sha512.msi", DigestAlgorithm::Sha512, &pem_key()),
        ("ec384.msi", DigestAlgorithm::Sha384, &ec),
    ] {
        let out = dir.join(name);
        sign_msi(&fixture("test.msi"), &out, alg, key);
        let (hash, code) = verify(&signtool, &out);
        assert_eq!(
            code, UNTRUSTED_ROOT,
            "{name}: only the untrusted test root may fail"
        );
        let ours: String = endorse_core::msi::file_digest::<RustCrypto>(&out, alg)
            .unwrap()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        assert_eq!(hash, ours, "{name}: signtool's hash is ours");
    }
    let status = powershell_status(&dir.join("sha256.msi"));
    assert_eq!(
        status,
        "UnknownError|O=endorse tests, CN=endorse Test Signer"
    );
    let _ = fs::remove_dir_all(dir);
}

/// A storage below the root, with its own class ID and streams, as merge
/// modules and embedded transforms have: checks the recursion and the order
/// of class IDs in the hash.
#[cfg(feature = "msi")]
#[test]
fn signtool_accepts_nested_storages() {
    use std::io::Write;
    let Some(signtool) = signtool() else {
        eprintln!("skipped: no signtool (Windows SDK) installed");
        return;
    };
    let dir = scratch("msi-nested");
    let file = dir.join("nested.msi");
    fs::copy(fixture("test.msi"), &file).unwrap();
    {
        let mut cf = cfb::open_rw(&file).unwrap();
        cf.create_storage("/Inner").unwrap();
        cf.set_storage_clsid(
            "/Inner",
            uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0011_2233_4455_6677),
        )
        .unwrap();
        cf.create_stream("/Inner/b")
            .unwrap()
            .write_all(b"bee")
            .unwrap();
        cf.create_stream("/Inner/A")
            .unwrap()
            .write_all(&[7; 5000])
            .unwrap();
        cf.create_storage("/Inner/Deeper").unwrap();
        cf.create_stream("/Inner/Deeper/x")
            .unwrap()
            .write_all(b"x")
            .unwrap();
        cf.create_stream("/zz")
            .unwrap()
            .write_all(b"after")
            .unwrap();
        cf.flush().unwrap();
    }
    sign_msi(&file, &file, DigestAlgorithm::Sha256, &pem_key());
    assert_eq!(verify(&signtool, &file).1, UNTRUSTED_ROOT);

    // Changing a stream in the nested storage breaks the signature.
    {
        let mut cf = cfb::open_rw(&file).unwrap();
        let mut s = cf.open_stream("/Inner/Deeper/x").unwrap();
        s.write_all(b"y").unwrap();
        s.flush().unwrap();
    }
    assert_eq!(verify(&signtool, &file).1, BAD_DIGEST);
    let _ = fs::remove_dir_all(dir);
}

#[cfg(feature = "msi")]
#[test]
fn timestamping_an_msi_signtool_signed() {
    use common::{FakeTsa, Fault, Servers};
    use endorse_core::timestamp::Rfc3161;
    let Some(signtool) = signtool() else {
        eprintln!("skipped: no signtool (Windows SDK) installed");
        return;
    };
    let dir = scratch("msi-restamp");
    let file = dir.join("by-signtool.msi");
    fs::copy(fixture("test.msi"), &file).unwrap();
    let status = Command::new(&signtool)
        .args(["sign", "/q", "/fd", "sha256", "/f"])
        .arg(fixture("leaf-aes.pfx"))
        .args(["/p", "test-password"])
        .arg(&file)
        .status()
        .unwrap();
    assert!(status.success(), "signtool sign");
    let (hash_before, _) = verify(&signtool, &file);

    let tsa = Rfc3161::<RustCrypto, _>::new(
        vec!["fake://0".into()],
        Servers(vec![FakeTsa::new(Fault::None)]),
    );
    endorse_core::msi::timestamp_file::<RustCrypto>(&file, &file, &tsa, None).unwrap();

    let (hash_after, code) = verify(&signtool, &file);
    assert_eq!(hash_after, hash_before, "the signed content is unchanged");
    assert_eq!(code, UNTRUSTED_ROOT, "only the test roots are untrusted");
    let path = file.display().to_string().replace('\'', "''");
    let stamper = powershell(&format!(
        "$s = Get-AuthenticodeSignature -LiteralPath '{path}'; \"$($s.Status)|$($s.TimeStamperCertificate.Subject)\""
    ));
    assert_eq!(stamper, "UnknownError|CN=endorse Test TSA");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn signtool_and_imagehlp_accept_a_signed_pe32() {
    let dir = scratch("pe32");
    let out = dir.join("signed32.exe");
    sign(
        &fixture("tiny-i686.exe"),
        &out,
        DigestAlgorithm::Sha384,
        &pem_key(),
    );
    if let Some(signtool) = signtool() {
        let (hash, code) = verify(&signtool, &out);
        assert_eq!(
            code, UNTRUSTED_ROOT,
            "only the untrusted test root may fail"
        );
        assert_eq!(
            hash,
            "46A30D04B15EBEFF99B1FC7CDF85B30F88052261E0CFFC370DF27A9A12796D2D680EE164BEBF0E5810A575C005A99945"
        );
    }
    let path = out.display().to_string().replace('\'', "''");
    let checksums = powershell(&format!(
        "Add-Type -Namespace W -Name Ih -MemberDefinition '[DllImport(\"imagehlp.dll\", CharSet=CharSet.Unicode)] \
         public static extern uint MapFileAndCheckSumW(string f, out uint h, out uint c);'; \
         $h = 0; $c = 0; [void][W.Ih]::MapFileAndCheckSumW('{path}', [ref]$h, [ref]$c); \"$h|$c\""
    ));
    let (header, computed) = checksums.split_once('|').expect("two numbers");
    assert_eq!(header, computed, "header checksum matches imagehlp's");
    assert_ne!(header, "0");
    let _ = fs::remove_dir_all(dir);
}
