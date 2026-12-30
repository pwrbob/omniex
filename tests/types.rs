//! Per-type behavior: field metadata, boundaries, and invalid input.

mod common;

use std::collections::BTreeSet;

use common::{VECTORS, vector_for};
use omniex::types::{
    ArubaSha1, Blake2b, DjangoSha1, Episerver, Hmac, JuniperScreenos, LdapSha1, LdapSsha1,
    MacosSha1, Md4, Md5Crypt, MongodbScram, Mschapv2, Mssql2000, OracleSha1, Phpass, SaltedMd5,
    ScramSha256, WpaPmkid, XmppScram,
};
use omniex::{
    Describe, Mode, ModeCompat, Parse, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
    registry,
};

#[test]
fn every_type_describes_every_field() {
    let expected: &[(&str, &[&str])] = &[
        ("md4", &["digest"]),
        ("md5", &["digest"]),
        ("salted-md5", &["digest", "salt"]),
        ("hmac", &["digest", "salt", "password_is_key"]),
        ("sha1", &["digest"]),
        ("salted-sha1", &["digest", "salt"]),
        ("oracle-sha1", &["digest", "salt"]),
        ("ldap-sha1", &["digest"]),
        ("ldap-ssha1", &["digest", "salt"]),
        ("macos-sha1", &["salt", "digest"]),
        ("django-sha1", &["salt", "digest"]),
        ("aruba-sha1", &["salt", "digest"]),
        ("mssql-2000", &["salt", "padding", "digest"]),
        ("mssql-2005", &["salt", "digest"]),
        ("peoplesoft-sha1", &["digest"]),
        ("episerver", &["salt", "digest"]),
        ("mysql323", &["digest"]),
        ("phpass", &["prefix", "iterations", "salt", "digest"]),
        ("md5crypt", &["rounds", "salt", "digest"]),
        ("juniper-ive", &["iv", "ciphertext"]),
        ("juniper-screenos", &["digest", "username"]),
        ("blake2b", &["digest"]),
        ("salted-blake2b", &["digest", "salt"]),
        ("ntlm", &["digest"]),
        ("dcc", &["digest", "username"]),
        ("sha224", &["digest"]),
        ("sha256", &["digest"]),
        ("salted-sha256", &["digest", "salt"]),
        ("hmailserver", &["salt", "digest"]),
        ("sha512", &["digest"]),
        ("salted-sha512", &["digest", "salt"]),
        ("ldap-ssha256", &["digest", "salt"]),
        ("episerver-net4", &["salt", "digest"]),
        ("descrypt", &["salt", "digest"]),
        ("apr1", &["rounds", "salt", "digest"]),
        ("ldap-ssha512", &["digest", "salt"]),
        ("macos-sha512", &["salt", "digest"]),
        ("mssql-2012", &["salt", "digest"]),
        ("sha512crypt", &["rounds", "salt", "digest"]),
        ("dcc2", &["iterations", "username", "digest"]),
        ("cisco-pix", &["digest"]),
        ("cisco-asa", &["crypt", "salt"]),
        ("phps", &["salt", "digest"]),
        ("lm", &["digest"]),
        ("oracle-h", &["digest", "username"]),
        ("bcrypt", &["prefix", "cost", "salt", "digest"]),
        (
            "sunmd5",
            &["prefix", "rounds", "salt", "closed_salt", "digest"],
        ),
        ("mediawiki-b", &["salt", "digest"]),
        ("md5-two-salts", &["digest", "salt1", "salt2"]),
        ("iscsi-chap", &["digest", "challenge", "chap_id"]),
        ("half-md5", &["digest"]),
        (
            "ike-psk",
            &[
                "g_xr", "g_xi", "cky_r", "cky_i", "sai_b", "idir_b", "ni_b", "nr_b", "hash_r",
                "nortel",
            ],
        ),
        (
            "netntlmv1",
            &[
                "username",
                "domain",
                "lm_response",
                "nt_response",
                "challenge",
            ],
        ),
        (
            "netntlmv2",
            &["username", "domain", "challenge", "nt_proof", "blob"],
        ),
        ("cisco-ios4", &["digest"]),
        ("samsung-android", &["digest", "salt"]),
        ("ripemd", &["digest"]),
        ("whirlpool", &["digest"]),
        ("gost", &["sbox", "digest"]),
        ("cram-md5", &["challenge", "user", "digest"]),
        ("rakp", &["session", "digest"]),
        ("sap-bcode", &["user", "digest"]),
        ("sap-passcode", &["user", "digest"]),
        ("android-fde", &["salt", "digest", "data"]),
        ("android-fde-samsung", &["salt", "digest", "iv"]),
        (
            "chacha20",
            &["position", "offset", "iv", "plaintext", "ciphertext"],
        ),
        (
            "bitcoin-wallet",
            &["master", "salt", "rounds", "ckey", "public_key"],
        ),
        (
            "iphone-passcode",
            &["uid_key", "salt", "iterations", "class_key"],
        ),
    ];

    for (slug, names) in expected {
        let descriptor = registry::by_slug(slug).expect("registered");
        let vector = vector_for(descriptor).expect("vector");
        let entry = vector.hashcat.first().expect("hashcat vector");
        let value = registry::parse(descriptor, &entry.text(), &ParseOptions::default())
            .unwrap_or_else(|error| panic!("`{slug}` failed to parse: {error}"));
        let described = value.describe();

        assert_eq!(described.len(), names.len(), "`{slug}` field count changed");
        for (entry, name) in described.iter().zip(*names) {
            assert_eq!(entry.field.name, *name, "`{slug}` field order changed");
            assert!(
                !entry.field.description.is_empty(),
                "`{slug}` field `{name}` has no description"
            );
            assert!(
                !entry.value.is_empty() || entry.field.ty.starts_with("Option"),
                "`{slug}` field `{name}` is empty"
            );
        }
    }
}

#[test]
fn invalid_inputs_return_stable_error_kinds() {
    let zeros = |len: usize| "0".repeat(len);
    let cases: Vec<(String, String, ParseErrorKind)> = vec![
        ("md4".into(), "".into(), ParseErrorKind::Empty),
        ("md4".into(), "abcd".into(), ParseErrorKind::InvalidLength),
        ("md5".into(), "".into(), ParseErrorKind::Empty),
        ("md5".into(), "zz".into(), ParseErrorKind::InvalidLength),
        (
            "salted-md5".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "salted-md5".into(),
            format!("{}:x", "z".repeat(32)),
            ParseErrorKind::InvalidHex,
        ),
        (
            "salted-md5".into(),
            format!("{}:a:b", zeros(32)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "hmac".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "hmac".into(),
            format!("{}:a:b", zeros(32)),
            ParseErrorKind::InvalidCharacter,
        ),
        ("sha1".into(), "abc".into(), ParseErrorKind::InvalidLength),
        (
            "salted-sha1".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "hmac".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "oracle-sha1".into(),
            format!("{}:abcd", zeros(40)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "ldap-sha1".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "ldap-sha1".into(),
            "{SHA}!!!!".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "ldap-sha1".into(),
            "{SHA}YWJj".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "ldap-ssha1".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "ldap-ssha1".into(),
            "{SSHA}YWJj".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "macos-sha1".into(),
            "abc".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "django-sha1".into(),
            "sha2$x$y".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "django-sha1".into(),
            "sha1$x$zz".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "aruba-sha1".into(),
            "abc".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "aruba-sha1".into(),
            format!("{}99{}", zeros(8), zeros(40)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "mssql-2000".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "mssql-2000".into(),
            "0x0100abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "mssql-2005".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "mssql-2005".into(),
            "0x0100abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "peoplesoft-sha1".into(),
            "!!!!".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "peoplesoft-sha1".into(),
            "YWJj".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "episerver".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "episerver".into(),
            "$episerver$*0*MjEwNA==*!!!!".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "mysql323".into(),
            "abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "phpass".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "phpass".into(),
            "$P$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "phpass".into(),
            format!("$P$!{}", "a".repeat(30)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "md5crypt".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "md5crypt".into(),
            "$1$rounds=x$salt$hash".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "md5crypt".into(),
            "$1$salt$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "juniper-ive".into(),
            "!!!!".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "juniper-screenos".into(),
            "short:123".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "juniper-screenos".into(),
            format!("{}:abc", "n".repeat(30)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "blake2b".into(),
            "$BLAKE2$abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "blake2b".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "salted-blake2b".into(),
            "$BLAKE2$abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        ("ntlm".into(), "".into(), ParseErrorKind::Empty),
        ("ntlm".into(), "abcd".into(), ParseErrorKind::InvalidLength),
        (
            "dcc".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "dcc".into(),
            format!("{}:a:b", zeros(32)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "sha224".into(),
            "abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sha256".into(),
            "abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "salted-sha256".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "salted-sha256".into(),
            format!("{}:a:b", zeros(64)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "hmac".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "hmac".into(),
            format!("{}:a:b", zeros(64)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "hmailserver".into(),
            "abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sha512".into(),
            "abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "salted-sha512".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "salted-sha512".into(),
            format!("{}:a:b", zeros(128)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "hmac".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "hmac".into(),
            format!("{}:a:b", zeros(128)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "ldap-ssha256".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "ldap-ssha256".into(),
            "{SSHA256}YWJj".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "episerver-net4".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "episerver-net4".into(),
            "$episerver$*1*MjEwNA==*!!!!".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "descrypt".into(),
            "short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "descrypt".into(),
            "!!!!!!!!!!!!!".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "apr1".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "apr1".into(),
            "$apr1$rounds=x$salt$hash".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "apr1".into(),
            "$apr1$salt$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "ldap-ssha512".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "ldap-ssha512".into(),
            "{SSHA512}YWJj".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "macos-sha512".into(),
            "abc".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "mssql-2012".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "mssql-2012".into(),
            "0x0200abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sha512crypt".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "sha512crypt".into(),
            "$6$salt$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "dcc2".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "dcc2".into(),
            "$DCC2$x#user#00".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "cisco-pix".into(),
            "short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "cisco-pix".into(),
            "!!!!!!!!!!!!!!!!".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "cisco-asa".into(),
            "short:1".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "cisco-asa".into(),
            "YjDBNr.A0AN7DA8s:abcde".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "phps".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "phps".into(),
            "$PHPS$abc$00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "wpa-pmkid".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "wpa-pmkid".into(),
            "WPA*01*abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        ("lm".into(), "abcd".into(), ParseErrorKind::InvalidLength),
        (
            "lm".into(),
            "$LM$abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "axcrypt-sha1".into(),
            "b89eaac7e61417341b710b727768294d00000001".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "oracle-h".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "oracle-h".into(),
            "abcd:12".into(),
            ParseErrorKind::InvalidLength,
        ),
        ("bcrypt".into(), "abc".into(), ParseErrorKind::InvalidLength),
        (
            "bcrypt".into(),
            "$2z$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "sunmd5".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "sunmd5".into(),
            "$md5,rounds=x$salt$$hash".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "mediawiki-b".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "mediawiki-b".into(),
            "$B$abc$00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "md5-two-salts".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "md5-two-salts".into(),
            format!("{}:a", zeros(32)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "iscsi-chap".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "iscsi-chap".into(),
            format!("{}:zz:00", zeros(32)),
            ParseErrorKind::InvalidHex,
        ),
        (
            "half-md5".into(),
            "abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "ike-psk".into(),
            "abc".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "ike-psk".into(),
            format!("{}:{}", "00:".repeat(8).trim_end_matches(':'), zeros(18)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "ike-psk".into(),
            format!("$ike$*2*{}*{}", "00*".repeat(8).trim_end_matches('*'), zeros(16)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "ike-psk".into(),
            format!("$ike$*0*{}*{}", "AA*".repeat(8).trim_end_matches('*'), zeros(16)),
            ParseErrorKind::InvalidHex,
        ),
        (
            "ike-psk".into(),
            format!("{}:{}:00:{}", "00:".repeat(6).trim_end_matches(':'), zeros(128), zeros(32)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "netntlmv1".into(),
            "abc".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "netntlmv2".into(),
            "abc".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "cisco-ios4".into(),
            "abc".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "samsung-android".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "authme-sha256".into(),
            "abc".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "netwitness-sha256".into(),
            "abcd:00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sha1-utf16-username-salt".into(),
            format!("{}:salt:zz", zeros(40)),
            ParseErrorKind::InvalidHex,
        ),
        (
            "md5-two-salts".into(),
            format!("{}:a:b:c", zeros(32)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "aix-smd5".into(),
            "{smd5}short".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "ssha1-aix".into(),
            "{ssha1}06$salt$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sha256crypt".into(),
            "$5$salt$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "citrix-netscaler-sha1".into(),
            "2short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "wbb3".into(),
            format!("{}:abc", zeros(40)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bitwarden-encrypted-key".into(),
            "$bitwarden$1*5000*lulu@mailinator.com*20d9c3c9daaed076026b6cb5887d3273*0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bitwarden-encrypted-key".into(),
            "$bitwarden$0*6000*lulu@mailinator.com*20d9c3c9daaed076026b6cb5887d3273*0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bitwarden-encrypted-key".into(),
            "$bitwarden$0*5000*lulu@mailinator.com*20D9C3C9DAAED076026B6CB5887D3273*0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidHex,
        ),
        (
            "bitwarden-encrypted-key".into(),
            "$bitwarden$0*5000*lulu@mailinator.com*20d9c3c9daaed076026b6cb5887d3273*00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bitwarden-encrypted-key".into(),
            "$bitwarden$0*5000*aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*20d9c3c9daaed076026b6cb5887d3273*0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bestcrypt-container".into(),
            "$BestCrypt$1$4$3$16384$240$3154116612$128$32$51f7450dccbb1c947dd46138bf0d80d588b6938b02505642dde9e1ea61481485$1$a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bestcrypt-container".into(),
            "$BestCrypt$1$5$3$16384$241$3154116612$128$32$51f7450dccbb1c947dd46138bf0d80d588b6938b02505642dde9e1ea61481485$1$a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bestcrypt-container".into(),
            "$BestCrypt$1$5$3$16384$240$3154116611$128$32$51f7450dccbb1c947dd46138bf0d80d588b6938b02505642dde9e1ea61481485$1$a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bestcrypt-container".into(),
            "$BestCrypt$1$5$3$16384$240$3154116612$128$31$51f7450dccbb1c947dd46138bf0d80d588b6938b02505642dde9e1ea61481485$1$a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bestcrypt-container".into(),
            "$BestCrypt$1$5$3$16384$240$3154116612$128$32$51f7450dccbb1c947dd46138bf0d80d588b6938b02505642dde9e1ea61481485$2$a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bestcrypt-volume".into(),
            "$bcve$5$08$234b8182cee7098b$000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bestcrypt-volume".into(),
            "$bcve$3$08$000000000000000000000000000000000000000000000000$000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bestcrypt-volume".into(),
            "$bcve$3$008$234b8182cee7098b$000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "cardano-byron".into(),
            "$cardano$1$00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "cardano-byron".into(),
            "$cardano$2$0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "cardano-byron".into(),
            "$cardano$1$zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".into(),
            ParseErrorKind::InvalidHex,
        ),
        (
            "cardano-eternl".into(),
            "ETERNL:0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "cardano-eternl".into(),
            "ETERNL:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".into(),
            ParseErrorKind::InvalidHex,
        ),
        (
            "apple-dmg-v1".into(),
            "$dmg$1*19*9c82b419bdac1b3e6b71f8a6b99a7501f34b6950*40*5da479e292e0acf67a9fa3e24d0a767cae2f645ff63836665068637188f4b80295de79aabdbc2536*48*9b136165ee73418631ccf28d5e77073788ae921df596649a7a7789585db0f13f446d5927967e2ede20ce8a4f5389185d*1000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "apple-dmg-v1".into(),
            "$dmg$1*20*9c82b419bdac1b3e6b71f8a6b99a7501f34b6950*40*5da479e292e0acf67a9fa3e24d0a767cae2f645ff63836665068637188f4b80295de79aabdbc2536*48*9b136165ee73418631ccf28d5e77073788ae921df596649a7a7789585db0f13f446d5927967e2ede20ce8a4f5389185d*1000*1000*7".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "apple-dmg-v1".into(),
            "$dmg$1*20*9C82B419BDAC1B3E6B71F8A6B99A7501F34B6950*40*5DA479E292E0ACF67A9FA3E24D0A767CAE2F645FF63836665068637188F4B80295DE79AABDBC2536*48*9B136165EE73418631CCF28D5E77073788AE921DF596649A7A7789585DB0F13F446D5927967E2EDE20CE8A4F5389185D*1000".into(),
            ParseErrorKind::InvalidHex,
        ),
        (
            "apple-dmg-v2-3des".into(),
            "$dmg$2*20*0000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000*48*000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*1*16*00000000000000000000000000000000*2".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "apple-dmg-v2-3des".into(),
            "$dmg$2*20*0000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000*48*000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*1*16*00000000000000000000000000000000*1*00000000000000000000000000000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "apple-dmg-v2-3des".into(),
            "$dmg$2*21*000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000*48*000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*1*16*00000000000000000000000000000000*0".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "apple-dmg-v2-aes".into(),
            "$dmg$3*20*0000000000000000000000000000000000000000*128*64*00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*1000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "apple-dmg-v2-aes".into(),
            "$dmg$3*20*0000000000000000000000000000000000000000*192*64*00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*0".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "mozilla-3des".into(),
            "$mozilla$*3*19*1*5199adfab24e85e3f308bacf692115f23dcd4f8f*11*2a864886f70d010c050103*16*9debdebd4596b278de029b2b2285ce2e*20*2c4d938ccb3f7f1551262185ccee947deae3b8ae".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "mozilla-3des".into(),
            "$mozilla$*3*20*1*5199adfab24e85e3f308bacf692115f23dcd4f8f*11*2a864886f70d010c050104*16*9debdebd4596b278de029b2b2285ce2e*20*2c4d938ccb3f7f1551262185ccee947deae3b8ae".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "mozilla-3des".into(),
            "$mozilla$*3*20*1*5199adfab24e85e3f308bacf692115f23dcd4f8f*11*2a864886f70d010c050103*16*9debdebd4596b278de029b2b2285ce2e*20*2C4D938CCB3F7F1551262185CCEE947DEAE3B8AE".into(),
            ParseErrorKind::InvalidHex,
        ),
        (
            "mozilla-3des".into(),
            "$mozilla$*3*20*1*5199adfab24e85e3f308bacf692115f23dcd4f8f*11*2a864886f70d010c050103*20*9debdebd4596b278de029b2b2285ce2e00000000*20*2c4d938ccb3f7f1551262185ccee947deae3b8ae".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "mozilla-3des".into(),
            "$mozilla$*3DES*2c4d938ccb3f7f1551262185ccee947deae3b8*5199adfab24e85e3f308bacf692115f23dcd4f8f*9debdebd4596b278de029b2b2285ce2e".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "mozilla-3des".into(),
            "$mozilla$*AES*2c4d938ccb3f7f1551262185ccee947deae3b8ae*5199adfab24e85e3f308bacf692115f23dcd4f8f*9debdebd4596b278de029b2b2285ce2e".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "django-pbkdf2-sha256".into(),
            "$django$*1*pbkdf2_sha256$0$qPmFbibfAY06$x/geVEkdZSlJMqvIYJ7G6i5l/6KJ0UpvLUU6cfj83VM=".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "django-pbkdf2-sha256".into(),
            "$django$*1*pbkdf2_sha256$+10$qPmFbibfAY06$x/geVEkdZSlJMqvIYJ7G6i5l/6KJ0UpvLUU6cfj83VM=".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "django-pbkdf2-sha256".into(),
            "$django$*2*pbkdf2_sha256$10000$qPmFbibfAY06$x/geVEkdZSlJMqvIYJ7G6i5l/6KJ0UpvLUU6cfj83VM=".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "django-pbkdf2-sha256".into(),
            "$django$*1*pbkdf2_sha1$10000$qPmFbibfAY06$x/geVEkdZSlJMqvIYJ7G6i5l/6KJ0UpvLUU6cfj83VM=".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "django-pbkdf2-sha256".into(),
            "pbkdf2_sha256$10000$ssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssss$x/geVEkdZSlJMqvIYJ7G6i5l/6KJ0UpvLUU6cfj83VM=".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "nsec3".into(),
            "pi6a89u8tca930h8mvolklmesefc5gmn:fnmlbsik.net:35537886:1".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "nsec3".into(),
            "pi6a89u8tca930h8mvolklmesefc5gmn:.fnmlbsik..net:35537886:1".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "nsec3".into(),
            "pi6a89u8tca930h8mvolklmesefc5gmw:.fnmlbsik.net:35537886:1".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "nsec3".into(),
            "pi6a89u8tca930h8mvolklmesefc5gmn:.fnmlbsik.net:3553788:1".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "nsec3".into(),
            "pi6a89u8tca930h8mvolklmesefc5gmn:.fnmlbsik.net:35537886:65536".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "nsec3".into(),
            "$NSEC3$100$4141414141414141$8c2d583acbe22616c69bb457e0c2111ced0a6e77$example.com".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "nsec3".into(),
            "$NSEC3$100$4141414141414141$8C2D583ACBE22616C69BB457E0C2111CED0A6E77$example.com.".into(),
            ParseErrorKind::InvalidHex,
        ),
        (
            "nsec3".into(),
            "$NSEC3$100$4141414141414141$8c2d583acbe22616c69bb457e0c2111ced0a6e$example.com.".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "nsec3".into(),
            "$NSEC3$100000$4141414141414141$8c2d583acbe22616c69bb457e0c2111ced0a6e77$example.com.".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "wbb3".into(),
            "$wbb3$*1*0b053db07dc02bc6f6e24e00462f17e3c550af*e2063f7c629d852302d3020599376016ff340399".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "wbb3".into(),
            "$wbb3$*1*0B053DB07DC02BC6F6E24E00462F17E3C550AFA9*e2063f7c629d852302d3020599376016ff340399".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "wbb3".into(),
            "$wbb3$*2*0b053db07dc02bc6f6e24e00462f17e3c550afa9*e2063f7c629d852302d3020599376016ff340399".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "wbb3".into(),
            "$wbb3$*1*0b053db07dc02bc6f6e24e00462f17e3c550afa9*e2063f7c629d852302d3020599376016ff3403".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "qnx-md5".into(),
            "@m@abcd@12345678".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "pbkdf2-hmac".into(),
            "sha256:not-a-number:AAAA:AAAA".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "pbkdf2-hmac".into(),
            "md5:0:AAAA:AAAAAAAAAAAAAAAAAAAAAA==".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "pbkdf2-hmac".into(),
            "md5:1000:AAAA:AAAAAAAAAAAAAAAAAAAA".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "pbkdf2-hmac".into(),
            "md4:1000:AAAA:AAAAAAAAAAAAAAAAAAAAAA==".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "pbkdf2-hmac".into(),
            "$pbkdf2-hmac-md5$1000$00$0011".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "pbkdf2-hmac".into(),
            "$pbkdf2-hmac-md5$-1$00$00000000000000000000000000000000".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "pbkdf2-hmac".into(),
            format!("$pbkdf2-hmac-sha1$1000${}${}", "00".repeat(257), "00".repeat(20)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "pbkdf2-hmac".into(),
            "$pbkdf2-hmac-sha512$1000$00$00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "pbkdf2-hmac".into(),
            "$pbkdf2-sha256$1000$a+b=$UY9j5wlyxtsJqhDKTqua8Q3fMp0ojc2pOnErzr8ntL!".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "django-pbkdf2-sha256".into(),
            "pbkdf2_sha256$1000$x$!!!".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "passlib-pbkdf2-sha256".into(),
            "$pbkdf2-sha256$1000$salt".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "atlassian-pbkdf2-sha1".into(),
            "{PKCS5S2}AAAA".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sha1crypt".into(),
            "$sha1$1000$salt$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "drupal7".into(),
            "$S$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "macos-pbkdf2-sha512".into(),
            "$ml$1000$abcd$abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "web2py-pbkdf2-sha512".into(),
            "pbkdf2(1000,20,sha1)$salt$abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "crc32".into(),
            "abcd:00000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "siphash".into(),
            "00:2".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "hmac".into(),
            "abcd:key".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "salted-sha224".into(),
            "abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "fortigate256".into(),
            "SH2AAAA".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "qnx7-sha512".into(),
            "@S@abcd@abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "postgres-cram-md5".into(),
            "$postgres$user*1234*abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "mysql-cram-sha1".into(),
            "$mysqlna$notdecimal*abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "tacacs-plus".into(),
            "$tacacs-plus$x$00$00$00".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "pop3-apop".into(),
            "$apop$challenge$abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sasl-digest-md5".into(),
            "$sasl$DIGEST-MD5$realm$user".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "ospf-md5".into(),
            "$netmd5$abcd$abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "mysql-caching-sha2".into(),
            "$mysqlsha2$abcd*abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "coldfusion10".into(),
            "abcd:00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "des-plaintext".into(),
            "abcd:00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "aes-ecb-nokdf".into(),
            "abcd:00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "murmurhash64a".into(),
            "1234567890abcdef:nothex".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sha1-cx".into(),
            "abcd:00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5pa-aes".into(),
            "$krb5pa$17$user$realm".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5asrep-aes".into(),
            format!("$krb5asrep$17$user$realm${}${}", "00".repeat(12), "00".repeat(31)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5asrep-aes".into(),
            format!("$krb5asrep$18$REALMuser${}${}", "00".repeat(31), "00".repeat(12)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5asrep-aes".into(),
            format!("$krb5asrep$23$user$realm${}${}", "00".repeat(12), "00".repeat(32)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "krb5tgs-aes".into(),
            format!("$krb5tgs$23$user$realm${}${}", "00".repeat(12), "00".repeat(32)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "krb5tgs-aes".into(),
            format!("$krb5tgs$17$user$realm${}${}", "00".repeat(12), "00".repeat(31)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5tgs-aes".into(),
            format!("$krb5tgs$17$user$realm${}${}", "00".repeat(11), "00".repeat(32)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5tgs-aes".into(),
            format!("$krb5tgs$18$user$realm$spn${}${}", "00".repeat(12), "00".repeat(32)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "krb5tgs-aes".into(),
            format!("$krb5tgs$18${}${}", "00".repeat(12), "00".repeat(32)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5pa-aes".into(),
            format!("$krb5pa$19$user$realm${}", "00".repeat(56)),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "krb5pa-aes".into(),
            format!("$krb5pa$18$user$realm${}", "00".repeat(57)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5pa23".into(),
            format!("$krb5pa$23${}$realm$${}", "u".repeat(65), "00".repeat(52)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5pa23".into(),
            format!("$mskrb5$user$realm${}${}", "00".repeat(36), "00".repeat(16)),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5db-aes".into(),
            "$krb5db$17$user$realm$abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5db-old".into(),
            "$krb5db$9$user$realm$0011223344556677".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bitshares-v2".into(),
            "$BitShares$2*966306c48956604462f5b9e1613b3b70ebaaed4d7600b24a424ddb7d4cd56e55".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bitshares-v2".into(),
            "$BitShares$966306c48956604462f5b9e1613b3b70ebaaed4d7600b24a424ddb7d4cd56e55".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "bitshares-v2".into(),
            "$BitShares$0*966306c48956604462f5b9e1613b3b70".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bitshares-v2".into(),
            "$BitShares$0*966306c48956604462f5b9e1613b3b70ebaaed4d7600b24a424ddb7d4cd56e5500".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bitshares-v2".into(),
            "$BitShares$1*966306c48956604462f5b9e1613b3b70ebaaed4d7600b24a424ddb7d4cd56e55".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bitshares-v2".into(),
            "$BitShares$0*966306c48956604462f5b9e1613b3b70ebaaed4d7600b24a424ddb7d4cd56e5z".into(),
            ParseErrorKind::InvalidHex,
        ),
        (
            "bitshares-v2".into(),
            "$BitShares$0*0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "dragonfly-crypt".into(),
            "$3$123456789$EBG66iBCGfUfENOfqLUH/r9xQxI1cG373/hRop6j.oWs".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "dragonfly-crypt".into(),
            "$3$z$EBG66iBCGfUfENOfqLUH/r9xQxI1cG373/hRop6j.oW".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "dragonfly-crypt".into(),
            "$3$z$EBG66iBCGfUfENOfqLUH/r9xQxI1cG373/hRop6j.oW!".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "dragonfly-crypt".into(),
            "$5$z$EBG66iBCGfUfENOfqLUH/r9xQxI1cG373/hRop6j.oWs".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "encdatavault-md5".into(),
            "$encdv$2$1$ae07a8354f6fe3ca$a6066363d7cfc05e".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "encdatavault-md5".into(),
            "$encdv$1$5$ae07a8354f6fe3ca$a6066363d7cfc05e".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "encdatavault-md5".into(),
            "$encdv$1$1$ae07a8354f6fe3ca$a606".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "encdatavault-md5".into(),
            "$encdv$1$1$ae07a8354f6fe3ca$a6066363d7cfc05e$00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "encdatavault-md5".into(),
            "$encdv$3$1$ae07a8354f6fe3ca$a6066363d7cfc05e".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "encdatavault-pbkdf2".into(),
            "$encdv-pbkdf2$1$1$eb012112b3561e6e$01c7dca58660d6ae$4$9b1c$100000".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "encdatavault-pbkdf2".into(),
            "$encdv-pbkdf2$1$1$eb012112b3561e6e$01c7dca58660d6ae$2$9b1c$-1".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "epi".into(),
            "0x5F1D84A6DE97E2BEFB637A3CB5318AFEF0750B856CF1836BD1D4470175BE 0x4D5EFDFA".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "epi".into(),
            "0x5F1D84A6DE97E2BEFB637A3CB5318AFEF0750B856CF1836BD1D4470175BE_0x4D5EFDFA143EDF74193076F174AC47CEBF2F417F".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "krb5tgs23".into(),
            "$krb5tgs$23$user$realm$00$00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "krb5asrep3".into(),
            "$krb5asrep$3$user$realm$abcd$abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sspr".into(),
            "$sspr$0$100000$NONE$abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sspr".into(),
            "$sspr$2$abc$salt$abcd".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "sspr-pbkdf2-sha256".into(),
            "$pbkdf2-sha256$abc$salt$digest".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "sspr-pbkdf2-sha512".into(),
            "$pbkdf2-hmac-sha512$1000.salt".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "filezilla-server".into(),
            "abcd:123".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "citrix-netscaler-pbkdf2-sha256".into(),
            "5abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "fernet".into(),
            "short".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "cisco-ios9".into(),
            "$9$short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bsdi-crypt".into(),
            "_short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "radmin2".into(),
            "abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "fortigate".into(),
            "AK1AAAA".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sybase-ase".into(),
            "0xc007abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "citrix-netscaler-sha512".into(),
            "2short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "rails-restful-authentication".into(),
            "abcd:salt:key".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "tripcode".into(),
            "short".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "teamspeak3".into(),
            "$teamspeak$3$short$short".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "aes-crypt-sha256".into(),
            "$aescrypt$1*abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "jwt".into(),
            "header.payload.short".into(),
            ParseErrorKind::InvalidBase64,
        ),
        (
            "mojolicious".into(),
            "mojolicious=payload".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "ansible-vault".into(),
            "$ansible$0*0*abcd*abcd*abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "knx-ip-secure".into(),
            "$knx-ip-secure-device-authentication-code$*abcd*00*00".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "metamask".into(),
            "$metamask-short$aaaa$aaaa$aaaa".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "office2016-sheetprotection".into(),
            "$office$2016$0$100000$aaaa$aaaa".into(),
            ParseErrorKind::InvalidLength,
        ),
        ("haval".into(), "abcd".into(), ParseErrorKind::InvalidLength),
        (
            "cram-md5".into(),
            "$cram_md5$!".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "rakp".into(),
            "abcd:zz".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "rakp".into(),
            "zz:abcd".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sap-bcode".into(),
            "user$zz".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "sap-passcode".into(),
            "user$zz".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "android-fde".into(),
            "x".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "android-fde-samsung".into(),
            "abc".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "chacha20".into(),
            "$chacha20$*".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "bitcoin-wallet".into(),
            "$bitcoin$".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "oldoffice".into(),
            "$oldoffice$9*00*00*00".into(),
            ParseErrorKind::InvalidCharacter,
        ),
        (
            "office".into(),
            "$office$*2007".into(),
            ParseErrorKind::InvalidLength,
        ),
        (
            "pdf".into(),
            "$pdf$*1".into(),
            ParseErrorKind::InvalidCharacter,
        ),
    ];

    for (slug, input, kind) in cases {
        let descriptor = registry::by_slug(&slug).expect("registered");
        match registry::parse(descriptor, &input, &ParseOptions::default()) {
            Ok(_) => panic!("`{slug}` accepted invalid input `{input}`"),
            Err(error) => assert_eq!(
                error.kind, kind,
                "`{slug}` returned the wrong kind for `{input}`: {error:?}"
            ),
        }
    }
}

#[test]
fn parsers_never_panic_on_arbitrary_input() {
    let inputs = [
        "",
        ":",
        "$$",
        "{}",
        "0x",
        "$1$",
        "$P$",
        "$BLAKE2$",
        "$episerver$",
        "sha1$",
        "{SHA}",
        "{SSHA}",
        "\u{00e9}",
        "::::::",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ];

    for descriptor in registry::all() {
        for input in inputs {
            let _ = registry::parse(descriptor, input, &ParseOptions::default());
        }
    }
}

#[test]
fn structured_fields_are_decoded_not_kept_as_whole_strings() {
    let opts = ParseOptions::default();

    let oracle = OracleSha1::parse(
        "63ec5f6113843f5d229e2d49c068d983a9670d02:57677783202322766743",
        &opts,
    )
    .unwrap();
    assert_eq!(oracle.salt.len(), 10);
    assert_eq!(omniex::format::hex(oracle.salt), "57677783202322766743");

    let ldap = LdapSha1::parse("{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=", &opts).unwrap();
    assert_eq!(
        omniex::format::hex(ldap.digest),
        "b89eaac7e61417341b710b727768294d0e6a277b"
    );

    let ssha = LdapSsha1::parse("{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==", &opts).unwrap();
    assert_eq!(ssha.salt.len(), 8);

    let macos =
        MacosSha1::parse("86586886b8bd3c379d2e176243a7225e6aae969d293fe9a9", &opts).unwrap();
    assert_eq!(omniex::format::hex(macos.salt), "86586886");

    let django =
        DjangoSha1::parse("sha1$fe76b$02d5916550edf7fc8c886f044887f4b1abf9b013", &opts).unwrap();
    assert_eq!(django.salt, "fe76b");

    let aruba =
        ArubaSha1::parse("83377286015bcebb857b23b94331e2b316b6ecbe9fbf26c4fc", &opts).unwrap();
    assert_eq!(omniex::format::hex(aruba.salt), "83377286");

    let mssql = Mssql2000::parse(
        "0x0100778883860000000000000000000000000000000000000000eda3604e067a06f2732b05b9cb90b8a710996939",
        &opts,
    )
    .unwrap();
    assert_eq!(omniex::format::hex(mssql.salt), "77888386");
    assert_eq!(mssql.padding, [0u8; 20]);

    let phpass = Phpass::parse("$P$946647711V1klyitUYhtB8Yw5DMA/w.", &opts).unwrap();
    assert_eq!(phpass.prefix, "$P$");
    assert_eq!(phpass.iterations, 11);
    assert_eq!(phpass.salt, "46647711");
    assert_eq!(phpass.digest, "V1klyitUYhtB8Yw5DMA/w.");

    let md5crypt = Md5Crypt::parse("$1$38652870$DUjsu4TTlTsOe/xxZ05uf/", &opts).unwrap();
    assert_eq!(md5crypt.rounds, 0);
    assert_eq!(md5crypt.salt, "38652870");
    assert_eq!(md5crypt.digest, "DUjsu4TTlTsOe/xxZ05uf/");

    let blake = Blake2b::parse(
        "$BLAKE2$296c269e70ac5f0095e6fb47693480f0f7b97ccd0307f5c3bfa4df8f5ca5c9308a0e7108e80a0a9c0ebb715e8b7109b072046c6cd5e155b4cfd2f27216283b1e",
        &opts,
    )
    .unwrap();
    assert_eq!(blake.digest.len(), 64);

    let salted = SaltedMd5::parse("3d83c8e717ff0e7ecfe187f088d69954:343141", &opts).unwrap();
    assert_eq!(salted.salt, "343141");

    let hmac = Hmac::parse("e28e4e37e972a945e464b5226053bac0:40", &opts).unwrap();
    assert_eq!(hmac.salt, "40");

    let hmac_sha1 = Hmac::parse("02b256705348a28b1d6c0f063907979f7e0c82f8:10323", &opts).unwrap();
    assert_eq!(hmac_sha1.salt, "10323");

    let md4 = Md4::parse("afe04867ec7a3845145579a95f72eca7", &opts).unwrap();
    assert_eq!(md4.digest.len(), 16);

    let episerver =
        Episerver::parse("$episerver$*0*MjEwNA==*ZUgAmuaYTqAvisD0A427FA3oaWU", &opts).unwrap();
    assert_eq!(episerver.salt, b"2104");
    assert_eq!(episerver.digest.len(), 20);

    let screenos =
        JuniperScreenos::parse("nKjiFErqK7TPcZdFZsZMNWPtw4Pv8n:26506173", &opts).unwrap();
    assert_eq!(screenos.username, "26506173");
    assert_eq!(screenos.digest.len(), 30);

    let ntlm = omniex::types::Ntlm::parse("b4b9b02e6f09a9bd760f388b67351e2b", &opts).unwrap();
    assert_eq!(ntlm.digest.len(), 16);

    let dcc =
        omniex::types::Dcc::parse("c896b3c6963e03c86ade3a38370bbb09:54161084332", &opts).unwrap();
    assert_eq!(dcc.username, "54161084332");

    let sha224 = omniex::types::Sha224::parse(
        "e4fa1555ad877bf0ec455483371867200eee89550a93eff2f95a6198",
        &opts,
    )
    .unwrap();
    assert_eq!(sha224.digest.len(), 28);

    let sha256 = omniex::types::Sha256::parse(
        "127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df2caba935",
        &opts,
    )
    .unwrap();
    assert_eq!(sha256.digest.len(), 32);

    let sha512 = omniex::types::Sha512::parse(
        "82a9dda829eb7f8ffe9fbe49e45d47d2dad9664fbb7adf72492e3c81ebd3e29134d9bc12212bf83c6840f10e8246b9db54a4859b7ccd0123d86e5872c1e5082f",
        &opts,
    )
    .unwrap();
    assert_eq!(sha512.digest.len(), 64);

    let hmail = omniex::types::HmailServer::parse(
        "8fe7ca27a17adc337cd892b1d959b4e487b8f0ef09e32214f44fb1b07e461c532e9ec3",
        &opts,
    )
    .unwrap();
    assert_eq!(&hmail.salt, b"8fe7ca");

    let descrypt = omniex::types::DesCrypt::parse("24leDr0hHfb3A", &opts).unwrap();
    assert_eq!(descrypt.salt, "24");
    assert_eq!(descrypt.digest, "leDr0hHfb3A");

    let apr1 = omniex::types::Apr1::parse("$apr1$62722340$zGjeAwVP2KwY6MtumUI1N/", &opts).unwrap();
    assert_eq!(apr1.salt, "62722340");
    assert_eq!(apr1.digest, "zGjeAwVP2KwY6MtumUI1N/");

    let sha512crypt = omniex::types::Sha512Crypt::parse(
        "$6$72820166$U4DVzpcYxgw7MVVDGGvB2/H5lRistD5.Ah4upwENR5UtffLR4X4SxSzfREv8z6wVl0jRFX40/KnYVvK4829kD1",
        &opts,
    )
    .unwrap();
    assert_eq!(sha512crypt.salt, "72820166");
    assert_eq!(sha512crypt.digest.len(), 86);

    let episerver_net4 = omniex::types::EpiserverNet4::parse(
        "$episerver$*1*NDg1NTIz*8BFCg/YJBAuZs/wjbH3OWKe69BLr5Lao26ybpnD48Zk",
        &opts,
    )
    .unwrap();
    assert_eq!(episerver_net4.salt, b"485523");
    assert_eq!(episerver_net4.digest.len(), 32);

    let ssha256 = omniex::types::LdapSsha256::parse(
        "{SSHA256}L5Wk0zPY2lmoR5pH20zngq37KkxFwgTquEhx95rxfVk3Ng==",
        &opts,
    )
    .unwrap();
    assert_eq!(ssha256.digest.len(), 32);

    let ssha512 = omniex::types::LdapSsha512::parse(
        "{SSHA512}Bz8w5q6qEtB1Nnc8b1jfTvTXVTwohWag33oghQGOtLChnkZTw/cuJaHQlLJEI3AWKZGCRyLA6Phujdxo+is7AjA2MDcyNjY1Mg==",
        &opts,
    )
    .unwrap();
    assert_eq!(ssha512.digest.len(), 64);

    let macos512 = omniex::types::MacosSha512::parse(
        "07543781b07e905f6f947db8ae305c248b9e12f509b41097e852e2f450e824790e677ea7397b8a9a552b1c19ecf6a6e1dd3844fa5ee5db23976962859676f7d2fb85ca94",
        &opts,
    )
    .unwrap();
    assert_eq!(omniex::format::hex(macos512.salt), "07543781");

    let mssql12 = omniex::types::Mssql2012::parse(
        "0x02003788006711b2e74e7d8cb4be96b1d187c962c5591a02d5a6ae81b3a4a094b26b7877958b26733e45016d929a756ed30d0a5ee65d3ce1970f9b7bf946e705c595f07625b1",
        &opts,
    )
    .unwrap();
    assert_eq!(omniex::format::hex(mssql12.salt), "37880067");

    let dcc2 =
        omniex::types::Dcc2::parse("$DCC2$10240#6848#e2829c8af2232fa53797e2f0e35e4626", &opts)
            .unwrap();
    assert_eq!(dcc2.iterations, 10240);
    assert_eq!(dcc2.username, "6848");

    let pix = omniex::types::CiscoPix::parse("dRRVnUmUHXOTt9nk", &opts).unwrap();
    assert_eq!(pix.digest, "dRRVnUmUHXOTt9nk");

    let asa = omniex::types::CiscoAsa::parse("YjDBNr.A0AN7DA8s:4684", &opts).unwrap();
    assert_eq!(asa.salt, "4684");

    let phps = omniex::types::Phps::parse(
        "$PHPS$30353031383437363132$f02b0b2f25e5754edb04522c346ba243",
        &opts,
    )
    .unwrap();
    assert_eq!(phps.salt, b"0501847612");
}

#[test]
fn modes_are_reported_for_parsed_values() {
    for vector in VECTORS {
        let descriptor = registry::by_slug(vector.slug).expect("registered");
        for entry in vector.hashcat {
            let value = registry::parse(descriptor, &entry.text(), &ParseOptions::default())
                .unwrap_or_else(|error| panic!("`{}`: {error}", vector.slug));
            assert!(value.modes().contains(&omniex::Mode::Hashcat(entry.mode)));
        }
    }
}

#[test]
fn render_is_stable_across_repeated_round_trips() {
    for vector in VECTORS {
        let descriptor = registry::by_slug(vector.slug).expect("registered");
        for entry in vector.hashcat {
            let parsed =
                registry::parse(descriptor, &entry.text(), &ParseOptions::default()).unwrap();
            let first = parsed.render(&RenderOptions::default()).unwrap();
            let reparsed = registry::parse(descriptor, &first, &ParseOptions::default()).unwrap();
            assert_eq!(reparsed.render(&RenderOptions::default()).unwrap(), first);
        }
    }
}

/// Lines with numbers that the conformance vectors leave out.
fn lines_with_optional_numbers() -> Vec<(&'static str, String)> {
    let hex = |bytes: usize| "0a".repeat(bytes);
    let crypt = |digits: usize| "a".repeat(digits);
    let base64 = |bytes: usize| omniex::format::base64(vec![7; bytes]);
    vec![
        ("apr1", format!("$apr1$rounds=2000$salt${}", crypt(22))),
        ("sha256crypt", format!("$5$rounds=6000$salt${}", crypt(43))),
        ("sha512crypt", format!("$6$rounds=6000$salt${}", crypt(86))),
        (
            "metamask",
            format!(
                "$metamask$rounds=600000${}${}${}",
                base64(32),
                base64(16),
                base64(32)
            ),
        ),
        (
            "pdf",
            format!(
                "$pdf$Standard*{}*{}*16*{}*1*1*0*1*4*128*4294966268*3*2",
                hex(32),
                hex(32),
                hex(16)
            ),
        ),
        (
            "odf",
            format!(
                "$sxc$*0*0*1024*16*{}*8*{}*16*{}*756*760*{}",
                hex(20),
                hex(8),
                hex(16),
                hex(760)
            ),
        ),
    ]
}

/// Puts a `+` before every field that can be a number, and in place of its
/// first digit for fields of a fixed width. A text field keeps the sign, and
/// the value differs; a value that equals the one without the sign means that
/// a number was read loosely. A refusal must point at the number,
/// or at the start of a line whose tag the sign broke.
#[test]
fn numbers_never_accept_a_plus_sign() {
    let vectors = VECTORS.iter().flat_map(|vector| {
        let hashcat = vector.hashcat.iter().map(|entry| entry.text());
        let john = vector.john.iter().map(|entry| entry.text());
        hashcat.chain(john).map(|line| (vector.slug, line))
    });
    let mut loose = BTreeSet::new();
    for (slug, line) in vectors.chain(lines_with_optional_numbers()) {
        let descriptor = registry::by_slug(slug).expect("registered");
        let fields = |line: &str| {
            let value = registry::parse(descriptor, line, &ParseOptions::default()).ok()?;
            let described = value.describe().into_iter();
            Some(described.map(|entry| entry.value).collect::<Vec<_>>())
        };
        assert!(fields(&line).is_some(), "`{slug}` does not parse: {line}");
        let bytes = line.as_bytes();
        let starts = (0..bytes.len()).filter(|&index| {
            bytes[index].is_ascii_hexdigit()
                && (index == 0 || !bytes[index - 1].is_ascii_alphanumeric())
        });
        for start in starts {
            let (head, tail) = line.split_at(start);
            let rest = &tail[1..];
            for (plain, signed) in [
                (line.clone(), format!("{head}+{tail}")),
                (format!("{head}0{rest}"), format!("{head}+{rest}")),
            ] {
                match registry::parse(descriptor, &signed, &ParseOptions::default()) {
                    Ok(_) if fields(&plain) == fields(&signed) => {
                        loose.insert((slug, start));
                    }
                    Err(error) if error.message.ends_with("must be a decimal number") => {
                        let field = &signed[error.offset..];
                        assert!(
                            error.offset == 0 || field.starts_with('+') || field.starts_with("-+"),
                            "`{slug}`: {error} in {signed}"
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(
        loose.is_empty(),
        "a `+` was dropped at these offsets: {loose:?}"
    );
}

#[test]
fn numbers_that_would_not_render_back_are_refused() {
    let hex = |bytes: usize| "0a".repeat(bytes);
    let luks = vector_for(registry::by_slug("luks-v2").expect("registered")).expect("vector");
    let luks = luks.hashcat[0].text();
    let cases = [
        (
            "apfs",
            format!("$fvde$2$16${}$20000${}", hex(16), hex(40)),
            format!("$fvde$2$17${}$20000${}", hex(16), hex(40)),
            8,
        ),
        (
            "filevault2",
            format!("$fvde$1$16${}$20000${}", hex(16), hex(24)),
            format!("$fvde$1$15${}$20000${}", hex(16), hex(24)),
            8,
        ),
        (
            "rar5",
            format!("$rar5$16${}$15${}$8${}", hex(16), hex(16), hex(8)),
            format!("$rar5$16${}$15${}$9${}", hex(16), hex(16), hex(8)),
            78,
        ),
        (
            "apr1",
            format!("$apr1$rounds=1$salt${}", "a".repeat(22)),
            format!("$apr1$rounds=0$salt${}", "a".repeat(22)),
            13,
        ),
        (
            "sha256crypt",
            format!("$5$rounds=1$salt${}", "a".repeat(43)),
            format!("$5$rounds=0$salt${}", "a".repeat(43)),
            10,
        ),
        (
            "sha512crypt",
            format!("$6$rounds=1$salt${}", "a".repeat(86)),
            format!("$6$rounds=0$salt${}", "a".repeat(86)),
            10,
        ),
        (
            "luks-v2",
            luks.clone(),
            luks.replacen("$512$", "$66048$", 1),
            luks.find("$512$").expect("key size") + 1,
        ),
    ];
    for (slug, good, bad, offset) in cases {
        let descriptor = registry::by_slug(slug).expect("registered");
        let parse = |line: &str| registry::parse(descriptor, line, &ParseOptions::default());
        assert!(parse(&good).is_ok(), "`{slug}`");
        let error = parse(&bad).err().expect(slug);
        assert_eq!(
            (error.kind, error.offset),
            (ParseErrorKind::InvalidLength, offset),
            "`{slug}`: {error}"
        );
    }
}

#[test]
fn describe_is_not_empty_for_any_type() {
    for descriptor in registry::all() {
        let vector = vector_for(descriptor).expect("vector");
        let hash = vector
            .hashcat
            .first()
            .map(|entry| entry.text())
            .or_else(|| vector.john.first().map(|entry| entry.text()))
            .expect("hashcat or john vector");
        let value = registry::parse(descriptor, &hash, &ParseOptions::default()).unwrap();
        assert!(!value.describe().is_empty());
    }
}

#[test]
fn value_dependent_modes_track_salt_and_key_limits() {
    let opts = ParseOptions::default();
    let digest32 = "0".repeat(32);

    let short = SaltedMd5::parse(&format!("{digest32}:00"), &opts).unwrap();
    let short_modes = short.modes();
    assert!(short_modes.contains(&omniex::Mode::Hashcat(21)));
    assert!(short_modes.contains(&omniex::Mode::Hashcat(24)));
    assert!(!short_modes.contains(&omniex::Mode::Hashcat(11)));

    let long = SaltedMd5::parse(&format!("{digest32}:{}", "1".repeat(32)), &opts).unwrap();
    let long_modes = long.modes();
    assert!(long_modes.contains(&omniex::Mode::Hashcat(11)));
    assert!(long_modes.contains(&omniex::Mode::Hashcat(12)));
    assert!(!long_modes.contains(&omniex::Mode::Hashcat(21)));

    let too_long = SaltedMd5::parse(&format!("{digest32}:{}", "a".repeat(300)), &opts).unwrap();
    assert!(too_long.modes().is_empty());

    let sha =
        omniex::types::SaltedSha1::parse(&format!("{}:{}", "0".repeat(40), "a".repeat(30)), &opts)
            .unwrap();
    let sha_modes = sha.modes();
    assert!(sha_modes.contains(&omniex::Mode::Hashcat(110)));
    assert!(!sha_modes.contains(&omniex::Mode::Hashcat(130)));

    let hmac = Hmac::parse(&format!("{}:{}", "0".repeat(32), "k".repeat(300)), &opts).unwrap();
    assert!(hmac.modes().is_empty());

    let sha256 = omniex::types::SaltedSha256::parse(
        &format!("{}:{}", "0".repeat(64), "a".repeat(30)),
        &opts,
    )
    .unwrap();
    assert!(sha256.modes().contains(&omniex::Mode::Hashcat(1410)));
    assert!(!sha256.modes().contains(&omniex::Mode::Hashcat(1430)));

    let sha512 = omniex::types::SaltedSha512::parse(
        &format!("{}:{}", "0".repeat(128), "a".repeat(30)),
        &opts,
    )
    .unwrap();
    assert!(sha512.modes().contains(&omniex::Mode::Hashcat(1710)));
    assert!(!sha512.modes().contains(&omniex::Mode::Hashcat(1730)));

    let blake = omniex::types::SaltedBlake2b::parse(
        &format!("$BLAKE2${}:{}", "0".repeat(128), "s".repeat(257)),
        &opts,
    )
    .unwrap();
    assert!(blake.modes().is_empty());
}

#[test]
fn as400_des_modes_follow_the_user_id_length() {
    use omniex::types::As400Des;
    use omniex::{Mode, Render, Tool};

    let opts = ParseOptions::default();
    let digest = "CA2E330B2FD1820E";

    let short = As400Des::parse(&format!("$as400des$AAAAAAAA*{digest}"), &opts).unwrap();
    assert!(short.modes().contains(&Mode::Hashcat(8501)));
    assert!(short.modes().contains(&Mode::John("as400-des")));

    let long = As400Des::parse(&format!("$as400des$AAAAAAAAAA*{digest}"), &opts).unwrap();
    assert_eq!(long.modes(), vec![Mode::John("as400-des")]);
    let hashcat = RenderOptions {
        tool: Tool::Hashcat,
        ..RenderOptions::default()
    };
    assert!(long.render(&hashcat).is_err());

    let error = As400Des::parse(&format!("$as400des$AAAAAAAAAAA*{digest}"), &opts).unwrap_err();
    assert_eq!(error.kind, ParseErrorKind::InvalidLength);
    assert!(
        As400Des::parse("$as400des$krb5tgs$3$$OPEN3*EC76FC0DEF5B0A83", &opts).is_err(),
        "fuzz regression: an over-long John user ID must not parse"
    );
}

#[test]
fn as400_ssha1_user_with_hashcat_separator_is_john_only() {
    use omniex::types::As400Ssha1;
    use omniex::{Mode, Render, Tool};

    let opts = ParseOptions::default();
    let value = As400Ssha1::parse(
        "$as400ssha1$4C106E52CA196986E1C52C7FCD02AF046B76C73C$ROB1*63\\",
        &opts,
    )
    .unwrap();
    assert_eq!(value.user, "ROB1*63\\");
    assert_eq!(value.modes(), vec![Mode::John("as400-ssha1")]);
    let hashcat = RenderOptions {
        tool: Tool::Hashcat,
        ..RenderOptions::default()
    };
    assert!(
        value.render(&hashcat).is_err(),
        "fuzz regression: a `*` in the user cannot be rendered for hashcat"
    );
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let rendered = value.render(&john).unwrap();
    assert_eq!(As400Ssha1::parse(&rendered, &opts).unwrap(), value);

    let plain = As400Ssha1::parse(
        "$as400ssha1$4C106E52CA196986E1C52C7FCD02AF046B76C73C$ROB",
        &opts,
    )
    .unwrap();
    assert!(plain.modes().contains(&Mode::Hashcat(35200)));
    assert!(plain.modes().contains(&Mode::John("as400-ssha1")));
}

#[test]
fn keepass_rejects_malformed_fields_and_keeps_rendering_stable() {
    use omniex::types::Keepass;
    use omniex::{Mode, Render, Tool};

    let opts = ParseOptions::default();
    let seed = "c40432355cce7348c48053ceea0a28e7d18859c4ea47e3a799c6300861f64b95";
    let transform = "265dafcc42e1537ff42e97e1e283c70014133be0fe2d420b4d24c6d57c9d2207";
    let iv = "a00e20a852694c15aabb074d61b902fa";
    let hash = "48dd553fb96f7996635f2414bfe6a1a8429ef0ffb71a1752abbef31853172c35";
    let keyfile = "5a26ea376cc5afc955104c334571d30486acbac512a94b75ca82a9e31dd97bf7";
    let v2 = format!("$keepass$*2*24569*0*{seed}*{transform}*{iv}*{hash}*{hash}");

    assert!(Keepass::parse(&v2, &opts).is_ok());
    assert!(Keepass::parse(&format!("{v2}*1*64*{keyfile}"), &opts).is_ok());
    let v1 = format!(
        "$keepass$*1*50000*0*{}*{transform}*{iv}*{hash}*1*16*{}",
        &seed[..32],
        &hash[..32]
    );
    assert!(Keepass::parse(&v1, &opts).is_ok());

    for bad in [
        format!("{v2}*"),
        format!("{v2}*1*64"),
        format!("{v2}*2*64*{keyfile}"),
        format!(
            "$keepass$*2*24569*0*{}*{transform}*{iv}*{hash}*{hash}",
            &seed[..32]
        ),
        format!("$keepass$*2*24569*0*{seed}*{transform}*{iv}*{hash}"),
        format!(
            "$keepass$*2*24569*0*{seed}*{transform}*{iv}*{hash}*zz{}",
            &hash[2..]
        ),
        format!(
            "$keepass$*1*50000*0*{}*{transform}*{iv}*{hash}*1*17*{}",
            &seed[..32],
            &hash[..32]
        ),
        format!(
            "$keepass$*1*50000*0*{}*{transform}*{iv}*{hash}*0*16*{}",
            &seed[..32],
            &hash[..32]
        ),
        format!(
            "$keepass$*1*50000*0*{}*{transform}*{iv}*{hash}",
            &seed[..32]
        ),
    ] {
        assert!(Keepass::parse(&bad, &opts).is_err(), "{bad}");
    }
    assert!(
        Keepass::parse(
            "$keepass$*2*24569*0*32355cce7348c48053cefcd2e97e1e283c70014133be/0fe2d420{x-is6, }Xb4d24c6d57c9d2207*a5f2414bfe6a1a8429ef0ffb71a16523bbfb2z*8*",
            &opts
        )
        .is_err(),
        "fuzz regression: an empty trailing field must not parse"
    );
    for crash in [
        "$keepass$*2*6000*0*111eUBoY*+v15161718121\"04**",
        "$keepass$*2*6000*0*111eUBoY*+v2rH'$skein$\"09**",
    ] {
        assert!(
            Keepass::parse(crash, &opts).is_err(),
            "fuzz regression from the nightly main run: {crash}"
        );
    }

    let chacha = Keepass::parse(
        &format!(
            "$keepass$*2*24569*2*{seed}*{transform}*{}*{hash}*{hash}",
            &iv[..24]
        ),
        &opts,
    )
    .unwrap();
    assert_eq!(chacha.modes(), vec![Mode::John("KeePass")]);
    let hashcat = RenderOptions {
        tool: Tool::Hashcat,
        ..RenderOptions::default()
    };
    assert!(chacha.render(&hashcat).is_err());
}

#[test]
fn pgp_modes_follow_the_string_to_key_and_cipher() {
    use omniex::Mode;
    use omniex::types::Pgp;

    let opts = ParseOptions::default();
    let base =
        "$gpg$*1*1*8*00*3*254*HASH*CIPHER*16*00000000000000000000000000000000*1*0000000000000000";

    let sha1 = Pgp::parse(&base.replace("HASH", "2").replace("CIPHER", "7"), &opts).unwrap();
    assert!(sha1.modes().contains(&Mode::Hashcat(17010)));
    assert!(!sha1.modes().contains(&Mode::Hashcat(17020)));
    assert!(sha1.modes().contains(&Mode::John("gpg")));

    let sha512 = Pgp::parse(&base.replace("HASH", "10").replace("CIPHER", "7"), &opts).unwrap();
    assert!(sha512.modes().contains(&Mode::Hashcat(17020)));
    assert!(!sha512.modes().contains(&Mode::Hashcat(17010)));

    let cast5 = Pgp::parse(&base.replace("HASH", "2").replace("CIPHER", "3"), &opts).unwrap();
    assert!(cast5.modes().contains(&Mode::Hashcat(17040)));
    assert!(!cast5.modes().contains(&Mode::Hashcat(17010)));

    let ecc = Pgp::parse(
        &base
            .replace("*1*1*8*", "*18*1*8*")
            .replace("HASH", "2")
            .replace("CIPHER", "7"),
        &opts,
    )
    .unwrap();
    assert!(ecc.modes().contains(&Mode::John("gpg")));
    assert!(!ecc.modes().contains(&Mode::Hashcat(17010)));
}

#[test]
fn pgp_symmetric_hashes_round_trip_and_stay_john_only() {
    let opts = ParseOptions::default();
    let text = "$gpg$*0*1*00*3*18*10*9*65536*0000000000000000";
    let descriptor = registry::by_slug("pgp").expect("registered");
    let parsed = registry::parse(descriptor, text, &opts).unwrap();
    assert_eq!(
        parsed
            .render(&RenderOptions {
                tool: omniex::Tool::John,
                ..RenderOptions::default()
            })
            .unwrap(),
        text
    );
    assert!(parsed.modes().contains(&omniex::Mode::John("gpg")));
    assert!(
        !parsed
            .modes()
            .iter()
            .any(|mode| matches!(mode, omniex::Mode::Hashcat(_)))
    );
}

#[test]
fn modes_fn_never_reports_undeclared_modes() {
    for descriptor in registry::all() {
        let vector = vector_for(descriptor).expect("vector");
        let mut samples = vector
            .hashcat
            .first()
            .map(|entry| vec![entry.text()])
            .unwrap_or_default();
        if let Some(entry) = vector.john.first() {
            samples.push(entry.text());
        }

        for sample in samples {
            if let Ok(value) = registry::parse(descriptor, &sample, &ParseOptions::default()) {
                for mode in value.modes() {
                    assert!(
                        descriptor.all_modes.contains(&mode),
                        "`{}` reported undeclared mode {mode:?}",
                        descriptor.slug
                    );
                }
            }
        }
    }
}

#[test]
fn parsers_never_panic_on_generated_unicode_and_punctuation() {
    const ALPHABET: &[char] = &[
        ':',
        '$',
        '*',
        '{',
        '}',
        '0',
        'a',
        'F',
        '-',
        ' ',
        '\n',
        '\u{00e9}',
        '\u{20ac}',
        '\u{1f600}',
    ];
    let mut state = 0x9e37_79b9_u32;

    for length in 0..80 {
        let mut input = String::new();
        for _ in 0..length {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            input.push(ALPHABET[(state as usize) % ALPHABET.len()]);
        }
        for descriptor in registry::all() {
            if let Err(error) = registry::parse(descriptor, &input, &ParseOptions::default()) {
                assert!(
                    error.offset <= input.len(),
                    "`{}` reported an out-of-range offset for `{input}`",
                    descriptor.slug
                );
            }
        }
    }
}

#[test]
fn netntlm_and_ike_parsers_require_all_fields() {
    let cases = [
        ("netntlmv1", "user:domain:00:00:00"),
        ("netntlmv2", "user:domain:00:00:00"),
        ("ike-psk", "00:00:00:00:00:00:00:00"),
        ("ike-psk", "$ike$*0*00*00*00*00*00*00*00*00"),
    ];
    for (slug, input) in cases {
        let descriptor = registry::by_slug(slug).expect("registered");
        assert!(
            registry::parse(descriptor, input, &ParseOptions::default()).is_err(),
            "`{slug}` accepted an incomplete value"
        );
    }
}

#[test]
fn bcrypt_rejects_malformed_encodings_without_panicking() {
    let opts = ParseOptions::default();
    let valid = "$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou";
    assert!(omniex::types::Bcrypt::parse(valid, &opts).is_ok());

    let mut wrong_separator = valid.to_owned();
    wrong_separator.replace_range(6..7, "X");
    let mut bad_cost = valid.to_owned();
    bad_cost.replace_range(4..6, "03");
    let mut bad_alphabet = valid.to_owned();
    bad_alphabet.replace_range(7..8, "!");
    let mut bad_padding = valid.to_owned();
    bad_padding.replace_range(59..60, "A");
    let mut multibyte = "é".repeat(30);

    for input in [
        &wrong_separator,
        &bad_cost,
        &bad_alphabet,
        &bad_padding,
        &multibyte,
    ] {
        assert!(
            omniex::types::Bcrypt::parse(input, &opts).is_err(),
            "accepted `{input}`"
        );
    }

    multibyte.truncate(58);
    multibyte.push('é');
    assert!(omniex::types::Bcrypt::parse(&multibyte, &opts).is_err());
}

#[test]
fn unicode_salts_use_byte_lengths_for_mode_limits() {
    let opts = ParseOptions::default();
    let digest = "0".repeat(32);
    let salt = format!("{}é", "a".repeat(27));
    let value = SaltedMd5::parse(&format!("{digest}:{salt}"), &opts).unwrap();
    assert!(!value.modes().contains(&omniex::Mode::Hashcat(30)));
    assert!(!value.modes().contains(&omniex::Mode::Hashcat(40)));
    assert!(value.modes().contains(&omniex::Mode::Hashcat(10)));
}

#[test]
fn fernet_rejects_invalid_binary_structure() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use omniex::types::Fernet;

    let opts = ParseOptions::default();
    assert!(Fernet::parse("", &opts).is_err());
    assert!(Fernet::parse("not base64!", &opts).is_err());

    let wrong_version = URL_SAFE_NO_PAD.encode(
        [0x81]
            .into_iter()
            .chain(std::iter::repeat_n(0, 88))
            .collect::<Vec<_>>(),
    );
    assert!(Fernet::parse(&wrong_version, &opts).is_err());

    let wrong_ciphertext_size = URL_SAFE_NO_PAD.encode(
        [0x80]
            .into_iter()
            .chain(std::iter::repeat_n(0, 87))
            .collect::<Vec<_>>(),
    );
    assert!(Fernet::parse(&wrong_ciphertext_size, &opts).is_err());
}

#[test]
fn additional_john_only_types_reject_invalid_input() {
    let cases = [
        (
            "armory",
            "YXI6DKXVcrlt7I85ct/qzlUSXX1MCs+wbXVpJdtrw9RuXZpMowuOXmfqMiuFKj0/g/G2sQScLr6+dsiNrh/OOlsDzP4T60QAAIAAAgAAAIZidMeJWIXezaAL+WpoA5nbs9eGf5syXhOnHYF65Ftmo4p+jw==",
        ),
        (
            "formspring",
            "2a4fa0bf8c6a01dd625d3141746451ba51e07f99dc9143f1e25a37f65cb02eb4$RA",
        ),
        (
            "gost94crypt",
            "$gost94hash$salt$sG.6rfU0vKHX4eL00bUDqjXxaAcQHqpJQlM3ctfj013",
        ),
        (
            "iterated-sha256",
            "465865d4226c4d9696e601f2c99b25ae2c194ec01806bafc93933331acfc1a60e8bdcca8be9fa245a5fa16029bb52480915746f47d1c539d01da7ec6f37468d1",
        ),
        (
            "lotus85",
            "0040b2b17c344c236953f955b28e4865014034d1f664489d7f42b35fb6928a94dcffef7750ce029f94c83a582a80b4662d49b3fa45816143",
        ),
        (
            "po",
            "550c41c11bab48f9dbd8203ed313eef0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "oubliette-blowfish",
            "$oubliette-blowfish$16c863009dbc7a89fa26520aeeae5543beda0bbf41622be472d7c7320c8ea66f",
        ),
        (
            "oubliette-idea",
            "$oubliette-idea$e82bb8b871ed9a2b7d77afce662325a2c522844e0e91bde104b8e4f68044e991",
        ),
    ];

    for (slug, valid) in cases {
        let descriptor = registry::by_slug(slug).expect("registered");
        for input in ["", "not-a-hash"] {
            assert!(
                registry::parse(descriptor, input, &ParseOptions::default()).is_err(),
                "`{slug}` accepted `{input}`"
            );
        }
        assert!(
            registry::parse(descriptor, valid, &ParseOptions::default()).is_ok(),
            "`{slug}` rejected `{valid}`"
        );
    }
}

#[test]
fn structured_john_formats_reject_other_serializations() {
    let office = "$office$*2007*20*128*16*18410007331073848057180885845227*944c70a5ee6e5ab2a6a86ff54b5f621a*e6650f1f2630c27fd8fc0f5e56e2e01f99784b9f";
    let cases: &[(&str, &[&str])] = &[
        (
            "krb5db-aes",
            &[office, "REALM$deadbeef", "$krb18$REALM$", "REALM$zz"],
        ),
        ("leet", &[office, "salt$deadbeef", "$", "salt$"]),
        (
            "juniper-screenos",
            &[
                office,
                "admin$short",
                "admin$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            ],
        ),
        (
            "uuid-v3",
            &[
                "ab419066-13e0-5b0a-81e2-78d838da75dc:6ba7b810-9dad-11d1-80b4-00c04fd430c8",
                "not-a-uuid:6ba7b810-9dad-11d1-80b4-00c04fd430c8",
                "ab419066-13e0-3b0a-81e2-78d838da75dc:not-a-uuid",
            ],
        ),
        (
            "uuid-v5",
            &[
                "1cc9c588-793e-3b0a-a328-1dcf2519d238:6ba7b810-9dad-11d1-80b4-00c04fd430c8",
                "1cc9c588-793e-5098-a328-1dcf2519d238:6ba7b810-9dad",
            ],
        ),
        (
            "mongodb-scram",
            &[
                "$mongodb-scram$*1*dXNlcg==*10000*4p+f1tKpK18hQqrVr0UGOw==*Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=",
                "$mongodb-scram$*0*dXNlcg==*notanumber*4p+f1tKpK18hQqrVr0UGOw==*Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=",
                "$mongodb-scram$*0*dXNlcg==*0*4p+f1tKpK18hQqrVr0UGOw==*Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=",
                "$mongodb-scram$*0*dXNlcg==*+1*4p+f1tKpK18hQqrVr0UGOw==*Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=",
                "$mongodb-scram$*0*/w==*10000*4p+f1tKpK18hQqrVr0UGOw==*Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=",
                "$mongodb-scram$*0*dXNlcg==*10000*c2FsdA==*Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=",
                "$mongodb-scram$*0*dXNlcg==*10000*4p+f1tKpK18hQqrVr0UGOw==*QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "$scram$user$10000$4p+f1tKpK18hQqrVr0UGOw==",
                "$scram$user$10000$4p+f1tKpK18hQqrVr0UGOw==$QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "$scram$us$er$10000$4p+f1tKpK18hQqrVr0UGOw==$Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=",
                "$scram$payload",
            ],
        ),
        (
            "scram-sha256",
            &[
                "$mongodb-scram$*0*dXNlcg==*15000*4p+f1tKpK18hQqrVr0UGOw==*QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "$mongodb-scram$*1*dXNlcg==*15000*4p+f1tKpK18hQqrVr0UGOw==*Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=",
                "SCRAM-SHA-256$4096:4p+f1tKpK18hQqrVr0UGOw==$QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "SCRAM-SHA-256$4096:4p+f1tKpK18hQqrVr0UGOw==$Jv9lrpUQ2bVg2ZkXvRm2rppsqNw=:QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "SCRAM-SHA-256$0:4p+f1tKpK18hQqrVr0UGOw==$QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=:QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "SCRAM-SHA-256$4096:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA$QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=:QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "$scram-pbkdf2-sha256$x$4p+f1tKpK18hQqrVr0UGOw==$QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "$scram-pbkdf2-sha256$4096$$QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=",
                "$scram-pbkdf2-sha256$payload",
            ],
        ),
        (
            "xmpp-scram",
            &[
                "$xmpp-scram$1$4096$2$abcd$0000000000000000000000000000000000000000",
                "$xmpp-scram$0$4096$3$abcd$0000000000000000000000000000000000000000",
                "$xmpp-scram$0$4096$2$abcg$0000000000000000000000000000000000000000",
                "$xmpp-scram$0$4096$2$abcd$00000000000000000000000000000000000000",
                "$xmpp-scram$0$0$2$abcd$0000000000000000000000000000000000000000",
            ],
        ),
        (
            "krb5pa23",
            &[office, "$krb5pa$17$user$realm$salt$payload", "$mskrb5$"],
        ),
        (
            "krb5pa-aes",
            &[
                office,
                "$krb5pa$23$user$realm$salt$payload",
                "$krb5pa$19$user",
            ],
        ),
        (
            "netntlmv1",
            &[
                "User:::::1122334455667788",
                "User:::6E1EC36D3417CE9E09A4424309F116C4C991948DAEB4ADAD:ntlm-hash:1122334455667788",
                "User:::short::1122334455667788",
                "User:::6E1EC36D3417CE9E09A4424309F116C4C991948DAEB4ADAD::xyz",
            ],
        ),
        (
            "bitcoin-wif",
            &[
                "1cc9c588-793e-5098-a328-1dcf2519d238",
                "bc1q926ca6n7wz7gm2gfd8xc5p0vu687ngvnknpx74I",
            ],
        ),
    ];

    for (slug, inputs) in cases {
        let descriptor = registry::by_slug(slug).expect("registered");
        for input in *inputs {
            assert!(
                registry::parse(descriptor, input, &ParseOptions::default()).is_err(),
                "`{slug}` accepted `{input}`"
            );
        }
    }
}

#[test]
fn mschapv2_separates_the_domain_and_challenges() {
    let server = "d07054459a1fdbc266a006f0220e6fac";
    let nt = "33c8331a9b03b7e003f09dd253d740a2bead544143cc8bde";
    let peer = "3545cb1d89b507a5de104435e81b14a4";
    let parse = |line: &str| Mschapv2::parse(line, &ParseOptions::default());
    let render = |line: &str| {
        parse(line)
            .expect("parses")
            .render_value(&RenderOptions::default())
    };
    let tail = format!("{server}:{nt}:{peer}");

    let value = parse(&format!("LAB\\alice:::{tail}")).expect("parses");
    assert_eq!(value.domain.as_deref(), Some("LAB"));
    assert_eq!(value.username, "alice");
    assert_eq!(value.server_challenge.unwrap()[..2], [0xd0, 0x70]);
    assert_eq!(value.nt_response[..2], [0x33, 0xc8]);
    assert_eq!(value.peer_challenge.unwrap()[..2], [0x35, 0x45]);

    for account in ["alice", "LAB\\alice", "\\alice", "LAB\\a\\b"] {
        let line = format!("{account}:::{tail}");
        assert_eq!(render(&line), line);
    }
    assert_eq!(
        render(&format!("alice::LAB:{tail}")),
        format!("LAB\\alice:::{tail}")
    );
    assert!(parse(&format!("{}:::{tail}", "a".repeat(256))).is_ok());

    for line in [
        String::new(),
        "user:domain".to_owned(),
        format!("alice:x::{tail}"),
        format!("LAB\\alice::LAB:{tail}"),
        format!("{}:::{tail}", "a".repeat(257)),
        format!("alice:::{server}:{nt}:short"),
        format!("alice:::{server}:{peer}:{nt}"),
        format!("alice:::short:{nt}:{peer}"),
    ] {
        assert!(parse(&line).is_err(), "accepted `{line}`");
    }
}

#[test]
fn digest_only_types_reject_invalid_input() {
    for slug in [
        "ripemd",
        "whirlpool",
        "gost",
        "md2",
        "sha0",
        "tiger",
        "skein-512",
        "md6",
    ] {
        let descriptor = registry::by_slug(slug).expect("registered");
        for input in ["", "abc", "zz"] {
            assert!(
                registry::parse(descriptor, input, &ParseOptions::default()).is_err(),
                "`{slug}` accepted `{input}`"
            );
        }
    }
}

#[test]
fn iphone_passcode_requires_every_fixed_field() {
    let opts = ParseOptions::default();
    for input in [
        "$uido$",
        "$uido$77889b1bca161ce876d976a102c7bf82$3090545724551425617156367874312887832777$50000",
        "$uido$zz$3090545724551425617156367874312887832777$50000$2d4c86b71c0c04129a47c6468e2437d1fecd88e232a7b15112d5364682dc391dbbbb921cf6e02664",
        "$uido$77889b1bca161ce876d976a102c7bf82$3090545724551425617156367874312887832777$nope$2d4c86b71c0c04129a47c6468e2437d1fecd88e232a7b15112d5364682dc391dbbbb921cf6e02664",
    ] {
        assert!(
            omniex::types::IphonePasscode::parse(input, &opts).is_err(),
            "accepted `{input}`"
        );
    }
}

#[test]
fn legacy_volume_headers_reject_wrong_lengths() {
    for slug in ["truecrypt-legacy", "veracrypt-legacy"] {
        let descriptor = registry::by_slug(slug).expect("registered");
        for input in ["", "abcd", &"0".repeat(1023), &"g".repeat(1024)] {
            assert!(
                registry::parse(descriptor, input, &ParseOptions::default()).is_err(),
                "`{slug}` accepted `{input}`"
            );
        }
    }
}

#[test]
fn luks_headers_require_their_prefix_and_fields() {
    for slug in ["luks-v1", "luks-v2"] {
        let descriptor = registry::by_slug(slug).expect("registered");
        for input in ["", "not-a-hash", "$luks$1$", "$luks$2$"] {
            assert!(
                registry::parse(descriptor, input, &ParseOptions::default()).is_err(),
                "`{slug}` accepted `{input}`"
            );
        }
    }
}

#[test]
fn john_only_container_types_require_their_serialization() {
    for (slug, inputs) in [
        (
            "luks-header",
            [
                "$luks$0$592$00$1$AA==$0000000000000000000000000000000000000000",
                "$luks$1$592$zz$1$AA==$0000000000000000000000000000000000000000",
                "$luks$1$512$00$1$AA==$0000000000000000000000000000000000000000",
            ],
        ),
        (
            "truecrypt",
            [
                "truecrypt_SHA_512$00",
                "unknown$00",
                "truecrypt_RIPEMD_160$zz",
            ],
        ),
    ] {
        let descriptor = registry::by_slug(slug).expect("registered");
        for input in inputs {
            assert!(
                registry::parse(descriptor, input, &ParseOptions::default()).is_err(),
                "`{slug}` accepted `{input}`"
            );
        }
    }
}

#[test]
fn fixed_offset_types_reject_a_multibyte_character_at_a_field_boundary() {
    let slugs = [
        "android-fde-samsung",
        "aruba-sha1",
        "cisco-ios9",
        "cisco-ise-sha256",
        "citrix-netscaler-pbkdf2-sha256",
        "citrix-netscaler-sha1",
        "citrix-netscaler-sha512",
        "cram-md5-dovecot",
        "drupal7",
        "hmailserver",
        "krb5pa23",
        "macos-sha1",
        "macos-sha512",
        "mssql-2000",
        "mssql-2005",
        "mssql-2012",
        "phpass",
        "pwsafe-v2",
        "ssha1-aix",
        "ssha256-aix",
        "ssha512-aix",
        "sybase-ase",
        "truecrypt-legacy",
        "veracrypt-legacy",
        "wordpress-bcrypt",
    ];
    for slug in slugs {
        let descriptor = registry::by_slug(slug).expect("registered");
        let vector = vector_for(descriptor).expect("vector");
        let text = vector.hashcat[0].text();
        let start = if matches!(slug, "krb5pa23" | "wordpress-bcrypt") {
            text.rfind('$').expect("fixed-length tail") + 1
        } else {
            0
        };
        for index in start..text.len() - 1 {
            let mutated = format!("{}\u{e9}{}", &text[..index], &text[index + 2..]);
            assert!(
                registry::parse(descriptor, &mutated, &ParseOptions::default()).is_err(),
                "`{slug}` accepted `{mutated}`"
            );
        }
    }
}

#[test]
fn fixed_offset_john_forms_reject_a_multibyte_character_at_a_field_boundary() {
    for (slug, format) in [
        ("axcrypt-sha1", "Raw-SHA1-AxCrypt"),
        ("truecrypt", "tc_ripemd160"),
        ("epi", "EPI"),
    ] {
        let descriptor = registry::by_slug(slug).expect("registered");
        let vector = vector_for(descriptor).expect("vector");
        let text = vector
            .john
            .iter()
            .find(|vector| vector.format == format)
            .expect("John vector")
            .text();
        for index in 0..text.len() - 1 {
            let mutated = format!("{}\u{e9}{}", &text[..index], &text[index + 2..]);
            assert!(
                registry::parse(descriptor, &mutated, &ParseOptions::default()).is_err(),
                "`{slug}` accepted `{mutated}`"
            );
        }
    }
}

#[test]
fn aix_ssha_rejects_a_multibyte_character_in_the_exponent() {
    for (slug, input) in [
        (
            "ssha1-aix",
            "{ssha1}0\u{e9}$5586485655847243$V5f1Ff1y4dr7AWeVSSdv6N52..Y",
        ),
        ("ssha256-aix", "{ssha256}\u{e9}$2715084824104660$x"),
        ("ssha512-aix", "{ssha512}\u{20ac}$4653718755856803$x"),
    ] {
        let descriptor = registry::by_slug(slug).expect("registered");
        let error = registry::parse(descriptor, input, &ParseOptions::default())
            .err()
            .expect("non-digit exponent is rejected");
        assert_eq!(error.kind, ParseErrorKind::InvalidCharacter, "{slug}");
    }
}

#[test]
fn krb5asrep23_requires_the_account_separator() {
    let descriptor = registry::by_slug("krb5asrep23").expect("registered");
    for input in [
        "$krb5asrep$23$7ac7a*090a6e36e$RAR3+*0*45109af8ab2f297a*090e13181d22272c3(363b40454a4f54",
        "$krb5asrep$23$3e156ada591263b8aab0965f5aebd837$007497cb51b6c8116d6407a782ea0e1c",
        "$krb5asrep$23$user$realm",
    ] {
        assert!(
            registry::parse(descriptor, input, &ParseOptions::default()).is_err(),
            "accepted `{input}`"
        );
    }
}

#[test]
fn rar3p_modes_follow_the_storage_method_and_hashcat_limits() {
    use omniex::types::Rar3p;
    use omniex::{Mode, ModeCompat};

    let opts = ParseOptions::default();
    let modes = |pack: u32, unpack: u32, method: &str| {
        let data = "00".repeat(pack as usize);
        Rar3p::parse(
            &format!("$RAR3$*1*0011223344556677*01020304*{pack}*{unpack}*1*{data}*{method}"),
            &opts,
        )
        .unwrap()
        .modes()
    };
    let john = Mode::John("rar");
    assert_eq!(modes(16, 14, "30"), vec![Mode::Hashcat(23700), john]);
    assert_eq!(
        modes(16, 40, "30"),
        vec![john],
        "stored data larger than the stream"
    );
    assert_eq!(modes(32, 64, "33"), vec![Mode::Hashcat(23800), john]);
    assert_eq!(
        modes(400_000, 400_000, "33"),
        vec![john],
        "above hashcat's 320 KiB"
    );
}

#[test]
fn kerberos_db_keys_render_for_both_tools_while_the_username_is_known() {
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let field = |value: &dyn omniex::HashValue, name: &str| {
        value
            .describe()
            .into_iter()
            .find(|entry| entry.field.name == name)
            .map(|entry| entry.value)
            .expect("field")
    };
    for (slug, hashcat, john_form) in [
        (
            "krb5db-aes",
            "$krb5db$17$test$TEST.LOCAL$1c41586d6c060071e08186ee214e725e",
            "$krb17$TEST.LOCALtest$1c41586d6c060071e08186ee214e725e",
        ),
        (
            "krb5db-aes",
            "$krb5db$18$test$TEST.LOCAL$266b5a53a6d663c3f69174f3309acada8e467c097c7973699f86286a6cf1a6c7",
            "$krb18$TEST.LOCALtest$266b5a53a6d663c3f69174f3309acada8e467c097c7973699f86286a6cf1a6c7",
        ),
        (
            "krb5db-old",
            "$krb5db$1$test$TEST.LOCAL$7f153708497ae385",
            "$krb3$TEST.LOCALtest$7f153708497ae385",
        ),
    ] {
        let descriptor = registry::by_slug(slug).expect("registered");
        let value = registry::parse(descriptor, hashcat, &ParseOptions::default()).unwrap();
        assert_eq!(field(&*value, "username"), "test", "{slug}");
        assert_eq!(field(&*value, "realm"), "TEST.LOCAL", "{slug}");
        assert_eq!(field(&*value, "salt"), "", "{slug}");
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), hashcat);
        assert_eq!(value.render(&john).unwrap(), john_form, "{slug}");

        let value = registry::parse(descriptor, john_form, &ParseOptions::default()).unwrap();
        assert_eq!(field(&*value, "salt"), "TEST.LOCALtest", "{slug}");
        assert_eq!(field(&*value, "username"), "", "{slug}");
        assert_eq!(field(&*value, "realm"), "", "{slug}");
        assert!(
            value.render(&RenderOptions::default()).is_err(),
            "`{slug}`: John's form does not say where the realm ends"
        );
        assert_eq!(value.render(&john).unwrap(), john_form, "{slug}");

        let lower = hashcat.replace("TEST.LOCAL", "test.local");
        let value = registry::parse(descriptor, &lower, &ParseOptions::default()).unwrap();
        assert_eq!(
            value.render(&RenderOptions::default()).unwrap(),
            lower,
            "{slug}"
        );
        assert_eq!(
            value.render(&john).unwrap(),
            john_form,
            "`{slug}`: hashcat upper-cases the realm before deriving the key"
        );
    }

    let aes = registry::by_slug("krb5db-aes").expect("registered");
    let value = registry::parse(
        aes,
        "$krb5db$18$test$TEST.LOCAL$266b5a53a6d663c3f69174f3309acada8e467c097c7973699f86286a6cf1a6c7",
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(field(&*value, "etype"), "18");
    assert_eq!(
        field(&*value, "key"),
        "266b5a53a6d663c3f69174f3309acada8e467c097c7973699f86286a6cf1a6c7"
    );

    let bare = "OLYMPE.OLtest$214bb89cf5b8330112d52189ab05d9d05b03b5a961fe6d06203335ad5f339b26";
    let value = registry::parse(aes, bare, &ParseOptions::default()).unwrap();
    assert_eq!(field(&*value, "etype"), "18");
    assert_eq!(value.render(&john).unwrap(), format!("$krb18${bare}"));

    for (input, why) in [
        (
            format!("$krb17${}$1c41586d6c060071e08186ee214e725e", "R".repeat(122)),
            "John reads at most 121 salt bytes after `$krb17$`",
        ),
        (
            "$krb5db$17$test$TEST.LOCAL$266b5a53a6d663c3f69174f3309acada8e467c097c7973699f86286a6cf1a6c7".to_owned(),
            "an etype 17 key is 16 bytes",
        ),
        (
            "$krb5db$18$test$TEST.LOCAL$1c41586d6c060071e08186ee214e725e".to_owned(),
            "an etype 18 key is 32 bytes",
        ),
        (
            "$krb17$TEST.LOCALtest$266b5a53a6d663c3f69174f3309acada8e467c097c7973699f86286a6cf1a6c7".to_owned(),
            "John's `$krb17$` key is 16 bytes",
        ),
        (
            "OLYMPE.OLtest$1c41586d6c060071e08186ee214e725e".to_owned(),
            "the tagless form is etype 18",
        ),
        (
            "$krb5db$23$test$TEST.LOCAL$1c41586d6c060071e08186ee214e725e".to_owned(),
            "only etypes 17 and 18",
        ),
        (
            "$krb5db$017$test$TEST.LOCAL$1c41586d6c060071e08186ee214e725e".to_owned(),
            "hashcat reads the etype as part of its signature",
        ),
        (
            "$krb5db$17$$TEST.LOCAL$1c41586d6c060071e08186ee214e725e".to_owned(),
            "hashcat needs a username",
        ),
    ] {
        assert!(
            registry::parse(aes, &input, &ParseOptions::default()).is_err(),
            "{why}"
        );
    }
}

#[test]
fn kerberos_db_keys_follow_each_tools_field_limits() {
    let modes = |slug: &str, value: &str| {
        let descriptor = registry::by_slug(slug).expect("registered");
        registry::parse(descriptor, value, &ParseOptions::default())
            .unwrap()
            .modes()
    };
    let aes_key = "1c41586d6c060071e08186ee214e725e";
    let long = "u".repeat(512);
    assert_eq!(
        modes(
            "krb5db-aes",
            &format!("$krb5db$17${long}$TEST.LOCAL${aes_key}")
        ),
        [omniex::Mode::Hashcat(28800)],
        "hashcat takes 512-byte fields; John only 121 salt bytes"
    );
    assert_eq!(
        modes(
            "krb5db-aes",
            &format!("$krb5db$17${long}u$TEST.LOCAL${aes_key}")
        ),
        Vec::<omniex::Mode>::new()
    );
    assert_eq!(
        modes(
            "krb5db-aes",
            &format!("$krb5db$17$a*b$TEST.LOCAL${aes_key}")
        ),
        [omniex::Mode::John("krb5-17")],
        "hashcat would read `*b$TEST.LOCAL$` as an SPN"
    );

    let des_key = "7f153708497ae385";
    let user = "u".repeat(64);
    let realm = "R".repeat(64);
    assert_eq!(
        modes("krb5db-old", &format!("$krb5db$1${user}${realm}${des_key}")),
        [omniex::Mode::Hashcat(38400)],
        "hashcat 38400 takes 128 salt bytes; John 122 after `$krb3$`"
    );
    assert_eq!(
        modes(
            "krb5db-old",
            &format!("$krb5db$1${user}u${realm}${des_key}")
        ),
        Vec::<omniex::Mode>::new()
    );
}

#[test]
fn kerberos_db_keys_keep_the_spn_for_hashcat() {
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let aes17 = "1c41586d6c060071e08186ee214e725e";
    let aes18 = "266b5a53a6d663c3f69174f3309acada8e467c097c7973699f86286a6cf1a6c7";
    let des = "7f153708497ae385";
    for (slug, etype, john_tag, key, spn) in [
        ("krb5db-aes", 17, "$krb17$", aes17, "HTTP/web.test.local"),
        (
            "krb5db-aes",
            18,
            "$krb18$",
            aes18,
            "MSSQLSvc/db.test.local:1433",
        ),
        ("krb5db-old", 3, "$krb3$", des, "cifs/share$.test.local"),
        ("krb5db-old", 1, "$krb3$", des, ""),
    ] {
        let descriptor = registry::by_slug(slug).expect("registered");
        let parse = |line: &str| registry::parse(descriptor, line, &ParseOptions::default());
        let head = format!("$krb5db${etype}$test$TEST.LOCAL$");
        let line = format!("{head}*{spn}*${key}");
        let value = parse(&line).unwrap();
        let described = value.describe();
        let field = |name: &str| {
            described
                .iter()
                .find(|entry| entry.field.name == name)
                .map(|entry| entry.value.as_str())
                .expect("field")
        };
        assert_eq!(field("username"), "test", "{line}");
        assert_eq!(field("realm"), "TEST.LOCAL", "{line}");
        assert_eq!(field("spn"), spn);
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), line);
        assert_eq!(
            value.render(&john).unwrap(),
            format!("{john_tag}TEST.LOCALtest${key}"),
            "the SPN takes no part in the key"
        );
        for (line, why) in [
            (format!("{head}*{spn}${key}"), "the SPN must be closed"),
            (format!("{head}*{spn}*{key}"), "a `$` follows the SPN"),
            (format!("{head}{spn}*${key}"), "the SPN must be opened"),
            (format!("{head}*a*b*${key}"), "the SPN ends at the next `*`"),
            (format!("{head}*{spn}*$"), "the key is missing"),
            (format!("{head}*{spn}*$0{key}"), "the key length is fixed"),
        ] {
            assert!(parse(&line).is_err(), "{why}: {line}");
        }
    }
}

#[test]
fn nsec3_renders_the_same_name_hash_for_both_tools() {
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let descriptor = registry::by_slug("nsec3").expect("registered");
    for (hashcat, john_form) in [
        (
            "pi6a89u8tca930h8mvolklmesefc5gmn:.fnmlbsik.net:35537886:1",
            "$NSEC3$1$35537886$cc8ca427c8eb14918228b7f15a56cee39ec2c2d7$fnmlbsik.net.",
        ),
        (
            "fhnbpl94kf8c1ma8hd2v6ihlkf6ktpmn::42:0",
            "$NSEC3$0$42$7c6ebcd524a3d0c0d9488b45f34a35a3cd4ee6d7$.",
        ),
    ] {
        let value = registry::parse(descriptor, hashcat, &ParseOptions::default()).unwrap();
        assert_eq!(value.render(&john).unwrap(), john_form);
        let value = registry::parse(descriptor, john_form, &ParseOptions::default()).unwrap();
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), hashcat);
    }
}

#[test]
fn django_pbkdf2_offers_john_only_for_salts_it_reads() {
    let descriptor = registry::by_slug("django-pbkdf2-sha256").expect("registered");
    let digest = "x/geVEkdZSlJMqvIYJ7G6i5l/6KJ0UpvLUU6cfj83VM=";
    for (salt, john) in [("s".repeat(31), true), ("s".repeat(32), false)] {
        let value = registry::parse(
            descriptor,
            &format!("pbkdf2_sha256$10000${salt}${digest}"),
            &ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(
            value.modes().contains(&omniex::Mode::John("Django")),
            john,
            "{} salt bytes",
            salt.len()
        );
        assert!(value.modes().contains(&omniex::Mode::Hashcat(40022)));
    }
}

#[test]
fn kerberos_etype_23_accounts_are_optional_where_the_tools_allow() {
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let checksum = "3e156ada591263b8aab0965f5aebd837";
    let data = "00".repeat(40);
    let short = "00".repeat(32);

    let asrep = registry::by_slug("krb5asrep23").expect("registered");
    let with = format!("$krb5asrep$23$user@domain.com:{checksum}${data}");
    let without = format!("$krb5asrep$23${checksum}${data}");
    let value = registry::parse(asrep, &with, &ParseOptions::default()).unwrap();
    assert_eq!(value.render(&RenderOptions::default()).unwrap(), with);
    assert_eq!(value.render(&john).unwrap(), without);
    let value = registry::parse(asrep, &without, &ParseOptions::default()).unwrap();
    assert!(
        value.render(&RenderOptions::default()).is_err(),
        "hashcat needs the account"
    );
    let value = registry::parse(
        asrep,
        &format!("$krb5asrep$23$user:{checksum}${short}"),
        &ParseOptions::default(),
    )
    .unwrap();
    assert!(value.render(&john).is_err(), "John reads 40 bytes or more");
    assert_eq!(
        value.render(&RenderOptions::default()).unwrap(),
        format!("$krb5asrep$23$user:{checksum}${short}")
    );

    let tgs = registry::by_slug("krb5tgs23").expect("registered");
    for line in [
        format!("$krb5tgs$23$*user$realm$test/spn*${checksum}${data}"),
        format!("$krb5tgs$23${checksum}${data}"),
    ] {
        let value = registry::parse(tgs, &line, &ParseOptions::default()).unwrap();
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), line);
        assert_eq!(value.render(&john).unwrap(), line);
    }
}

#[test]
fn krb5tgs23_reads_accounts_that_are_not_three_fields() {
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let tail = format!("${}${}", "0a".repeat(16), "0b".repeat(48));
    let parse = |line: &str| omniex::types::Krb5Tgs23::parse(line, &ParseOptions::default());
    for (account, username, realm, spn) in [
        (
            "sql/host.example.org/65498",
            None,
            None,
            "sql/host.example.org/65498",
        ),
        ("EXAMPLE/HOST$", None, None, "EXAMPLE/HOST$"),
        (
            "user$REALM$sql/host",
            Some("user"),
            Some("REALM"),
            "sql/host",
        ),
        ("user$$sql/host", Some("user"), Some(""), "sql/host"),
        (
            "HOST$$REALM$sql/host",
            Some("HOST$"),
            Some("REALM"),
            "sql/host",
        ),
        (
            "HOST$$REALM$REALM/HOST$",
            Some("HOST$"),
            Some("REALM"),
            "REALM/HOST$",
        ),
    ] {
        let line = format!("$krb5tgs$23$*{account}*{tail}");
        let value = parse(&line).unwrap();
        assert_eq!(value.username.as_deref(), username, "{account}");
        assert_eq!(value.realm.as_deref(), realm, "{account}");
        assert_eq!(value.spn.as_deref(), Some(spn), "{account}");
        assert_eq!(
            value.modes(),
            [
                Mode::Hashcat(13100),
                Mode::Hashcat(35300),
                Mode::John("krb5tgs")
            ]
        );
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), line);
        assert_eq!(value.render(&john).unwrap(), line);
    }
    for account in ["*sql/host", "*sql/host*x", "*sql*host*"] {
        assert!(parse(&format!("$krb5tgs$23${account}{tail}")).is_err());
    }
}

#[test]
fn netntlmv2_with_a_client_challenge_is_johns_lmv2() {
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let descriptor = registry::by_slug("netntlmv2").expect("registered");
    let hashcat =
        "Administrator::FOODOM:1122334455667788:6f64c5c1e35f68dd80388c0f00f34406:f0f3ff27037aa69f";
    let lmv2 = "$NETLMv2$ADMINISTRATORFOODOM$1122334455667788$6f64c5c1e35f68dd80388c0f00f34406$f0f3ff27037aa69f";
    let value = registry::parse(descriptor, hashcat, &ParseOptions::default()).unwrap();
    assert_eq!(value.render(&john).unwrap(), lmv2);
    assert!(value.modes().contains(&omniex::Mode::John("netlmv2")));
    assert!(!value.modes().contains(&omniex::Mode::John("netntlmv2")));

    let value = registry::parse(descriptor, lmv2, &ParseOptions::default()).unwrap();
    assert_eq!(value.render(&john).unwrap(), lmv2);
    assert_eq!(
        value.render(&RenderOptions::default()).unwrap(),
        "::ADMINISTRATORFOODOM:1122334455667788:6f64c5c1e35f68dd80388c0f00f34406:f0f3ff27037aa69f",
        "hashcat hashes the uppercased user name and the domain, so an empty user and the identity are the same hash"
    );

    let long = format!(
        "$NETLMv2${}$1122334455667788$6f64c5c1e35f68dd80388c0f00f34406$f0f3ff27037aa69f",
        "A".repeat(50)
    );
    let value = registry::parse(descriptor, &long, &ParseOptions::default()).unwrap();
    assert!(
        value.render(&RenderOptions::default()).is_err(),
        "hashcat's domain field holds 45 bytes"
    );
}

#[test]
fn netntlmv2_identity_with_a_tool_separator_skips_that_tool() {
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let descriptor = registry::by_slug("netntlmv2").expect("registered");
    for input in [
        "OM\\AdmiWni$krbor:::1122334455667788:6F64C5C1E35F68DD80388C0F00F34406:F0F3FF27037AA69F",
        "$pbkdf2-hmac-md5$r:::1122334455667788:6F64C5C1E35F68DD80388C0F00F34406:F0F3FF27038AA69F",
    ] {
        let value = registry::parse(descriptor, input, &ParseOptions::default()).unwrap();
        assert_eq!(
            value.modes(),
            vec![omniex::Mode::Hashcat(5600), omniex::Mode::Hashcat(27100)],
            "John's $NETLMv2$ identity ends at the first `$`"
        );
        assert!(value.render(&john).is_err());
        let rendered = value.render(&RenderOptions::default()).unwrap();
        let reparsed = registry::parse(descriptor, &rendered, &ParseOptions::default()).unwrap();
        assert_eq!(
            reparsed.render(&RenderOptions::default()).unwrap(),
            rendered
        );
    }

    let colon =
        "$NETLMv2$USER:DOM$1122334455667788$6f64c5c1e35f68dd80388c0f00f34406$f0f3ff27037aa69f";
    let Err(error) = registry::parse(descriptor, colon, &ParseOptions::default()) else {
        panic!("a `:` in the LMv2 identity is rejected");
    };
    assert_eq!(error.kind, ParseErrorKind::InvalidCharacter);
    assert_eq!(error.offset, 13);
}

#[test]
fn bestcrypt_volume_offers_john_for_version_4_only() {
    let descriptor = registry::by_slug("bestcrypt-volume").expect("registered");
    let data = "00".repeat(96);
    let v3 = registry::parse(
        descriptor,
        &format!("$bcve$3$08$234b8182cee7098b${data}"),
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(v3.modes(), vec![omniex::Mode::Hashcat(23900)]);
    let v4 = registry::parse(
        descriptor,
        &format!("$bcve$4$08${}${data}", "00".repeat(24)),
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(
        v4.modes(),
        vec![
            omniex::Mode::Hashcat(24000),
            omniex::Mode::John("BestCryptVE4")
        ]
    );
}

#[test]
fn pbkdf2_hmac_renders_each_hash_function_for_both_tools() {
    let descriptor = registry::by_slug("pbkdf2-hmac").expect("registered");
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let md5 = registry::parse(
        descriptor,
        "md5:1000:NjAxMDY4MQ==:a00DtIW9hP9voC85fmEA5uVhgdDx67nSPSm9yADHjkI=",
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(
        md5.render(&john).unwrap(),
        "$pbkdf2-hmac-md5$1000$36303130363831$6b4d03b485bd84ff6fa02f397e6100e6e56181d0f1ebb9d23d29bdc800c78e42"
    );
    assert_eq!(
        md5.modes(),
        vec![
            omniex::Mode::Hashcat(40031),
            omniex::Mode::John("PBKDF2-HMAC-MD5")
        ]
    );

    let sha1 = registry::parse(
        descriptor,
        "$pbkdf2-hmac-sha1$1000.fd11cde0.27de197171e6d49fc5f55c9ef06c0d8751cd7250",
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(
        sha1.render(&RenderOptions::default()).unwrap(),
        "sha1:1000:/RHN4A==:J94ZcXHm1J/F9Vye8GwNh1HNclA="
    );
    assert_eq!(
        sha1.render(&john).unwrap(),
        "$pbkdf2-hmac-sha1$1000$fd11cde0$27de197171e6d49fc5f55c9ef06c0d8751cd7250"
    );

    let sha256 = registry::parse(
        descriptor,
        "$pbkdf2-sha256$1000$b1dWS2dab3dKQWhPSUg3cg$UY9j5wlyxtsJqhDKTqua8Q3fMp0ojc2pOnErzr8ntLE",
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(
        sha256.render(&RenderOptions::default()).unwrap(),
        "sha256:1000:b1dWS2dab3dKQWhPSUg3cg==:UY9j5wlyxtsJqhDKTqua8Q3fMp0ojc2pOnErzr8ntLE="
    );

    let md4 = registry::parse(
        descriptor,
        "$pbkdf2-hmac-md4$1$73616c74$1857f69412150bca4542581d0f9e7fd1",
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(md4.modes(), vec![omniex::Mode::John("PBKDF2-HMAC-MD4")]);
    assert!(md4.render(&RenderOptions::default()).is_err());
}

#[test]
fn pbkdf2_hmac_offers_only_the_tools_whose_limits_fit() {
    let descriptor = registry::by_slug("pbkdf2-hmac").expect("registered");
    let parse = |input: &str| {
        registry::parse(descriptor, input, &ParseOptions::default())
            .unwrap()
            .modes()
    };
    let digest = "A".repeat(43) + "=";
    // hashcat reads at most six iteration digits for MD5 and eight otherwise.
    assert_eq!(
        parse(&format!("md5:1000000:AAAA:{digest}")),
        vec![omniex::Mode::John("PBKDF2-HMAC-MD5")]
    );
    assert_eq!(
        parse(&format!("sha1:1000000:AAAA:{digest}")),
        vec![
            omniex::Mode::Hashcat(40032),
            omniex::Mode::John("PBKDF2-HMAC-SHA1")
        ]
    );
    // John needs a 32-byte SHA-256 digest and at most 179 salt bytes.
    assert_eq!(
        parse("sha256:1000:AAAA:AAAAAAAAAAAAAAAAAAAAAA=="),
        vec![omniex::Mode::Hashcat(40024)]
    );
    let long_salt = "A".repeat(240);
    assert_eq!(
        parse(&format!("sha1:1000:{long_salt}:{digest}")),
        vec![omniex::Mode::Hashcat(40032)]
    );
    // A 10-byte salt at 20000 iterations is a Cisco type 8 salt to John.
    assert_eq!(
        parse(&format!("sha256:20000:AAAAAAAAAAAAAA==:{digest}")),
        vec![omniex::Mode::Hashcat(40024)]
    );
    assert_eq!(
        parse(&format!("sha256:20001:AAAAAAAAAAAAAA==:{digest}")),
        vec![
            omniex::Mode::Hashcat(40024),
            omniex::Mode::John("PBKDF2-HMAC-SHA256")
        ]
    );
    // John's SHA-512 needs a full 64-byte digest.
    assert_eq!(
        parse(&format!("sha512:1000:AAAA:{digest}")),
        vec![omniex::Mode::Hashcat(40034)]
    );
}

#[test]
fn krb5pa23_reads_johns_mskrb5_form() {
    let descriptor = registry::by_slug("krb5pa23").expect("registered");
    let value = registry::parse(
        descriptor,
        "$mskrb5$user1$EXAMPLE.COM$08b5adda3ab0add14291014f1d69d145$a28da154fa777a53e23059647682eee2eb6c1ada7fb5cad54e8255114270676a459bfe4a",
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(
        value.render(&RenderOptions::default()).unwrap(),
        "$krb5pa$23$user1$EXAMPLE.COM$$a28da154fa777a53e23059647682eee2eb6c1ada7fb5cad54e8255114270676a459bfe4a08b5adda3ab0add14291014f1d69d145"
    );
}

#[test]
fn krb5asrep_aes_offers_each_tool_the_lengths_it_reads() {
    let descriptor = registry::by_slug("krb5asrep-aes").expect("registered");
    let parse =
        |input: String| registry::parse(descriptor, &input, &ParseOptions::default()).unwrap();
    let checksum = "00".repeat(12);
    let john = [
        omniex::Mode::John("krb5asrep"),
        omniex::Mode::John("krb5asrep-aes-opencl"),
    ];
    let short = parse(format!(
        "$krb5asrep$17$user$REALM${checksum}${}",
        "00".repeat(39)
    ));
    assert_eq!(short.modes(), vec![omniex::Mode::Hashcat(32100)]);
    let both = parse(format!(
        "$krb5asrep$18$user$REALM${checksum}${}",
        "00".repeat(40)
    ));
    let mut wanted = vec![omniex::Mode::Hashcat(32200)];
    wanted.extend(john);
    assert_eq!(both.modes(), wanted);
    let long = parse(format!(
        "$krb5asrep$18$REALMuser${}${checksum}",
        "00".repeat(4093)
    ));
    assert_eq!(long.modes(), vec![omniex::Mode::Hashcat(32200)]);
}

#[test]
fn krb5asrep_aes_gives_john_the_salt_hashcat_derives() {
    let descriptor = registry::by_slug("krb5asrep-aes").expect("registered");
    let data = "ab".repeat(40);
    let checksum = "cd".repeat(12);
    let value = registry::parse(
        descriptor,
        &format!("$krb5asrep$17$user$example.com${checksum}${data}"),
        &ParseOptions::default(),
    )
    .unwrap();
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    assert_eq!(
        value.render(&john).unwrap(),
        format!("$krb5asrep$17$EXAMPLE.COMuser${data}${checksum}")
    );
}

#[test]
fn krb5tgs_aes_offers_each_tool_the_forms_it_reads() {
    let descriptor = registry::by_slug("krb5tgs-aes").expect("registered");
    let parse =
        |input: String| registry::parse(descriptor, &input, &ParseOptions::default()).unwrap();
    let data = format!("{}${}", "00".repeat(12), "00".repeat(32));
    let both = |etype| {
        vec![
            omniex::Mode::Hashcat(etype),
            omniex::Mode::John("krb5tgs-sha1"),
        ]
    };
    let account = parse(format!("$krb5tgs$17$user$realm${data}"));
    assert_eq!(account.modes(), both(19600));
    let spn = parse(format!("$krb5tgs$18$user$realm$*HTTP/web.realm*${data}"));
    assert_eq!(spn.modes(), both(19700));
    // hashcat needs the user and realm; John reads the salt alone.
    let salt = parse(format!("$krb5tgs$18$REALMuser${data}"));
    assert_eq!(salt.modes(), vec![omniex::Mode::John("krb5tgs-sha1")]);
    // John counts `$` separators, hashcat looks for the SPN's `*`.
    let dollar = parse(format!("$krb5tgs$18$user$realm$*HTTP/a$b*${data}"));
    assert_eq!(dollar.modes(), vec![omniex::Mode::Hashcat(19700)]);
    let star = parse(format!("$krb5tgs$18$us*er$realm${data}"));
    assert_eq!(star.modes(), vec![omniex::Mode::John("krb5tgs-sha1")]);
    let long = parse(format!("$krb5tgs$18${}$realm${data}", "u".repeat(251)));
    assert_eq!(long.modes(), vec![omniex::Mode::Hashcat(19700)]);
}

#[test]
fn krb5tgs_aes_keeps_the_spn_and_salt_it_reads() {
    let descriptor = registry::by_slug("krb5tgs-aes").expect("registered");
    let data = format!("{}${}", "ab".repeat(12), "cd".repeat(32));
    for input in [
        format!("$krb5tgs$17$user$realm$*HTTP/web.realm*${data}"),
        format!("$krb5tgs$18$user$realm${data}"),
        format!("$krb5tgs$18$REALMuser${data}"),
    ] {
        let value = registry::parse(descriptor, &input, &ParseOptions::default()).unwrap();
        let john = RenderOptions {
            tool: omniex::Tool::John,
            ..RenderOptions::default()
        };
        assert_eq!(value.render(&john).unwrap(), input);
    }
    let value = omniex::types::Krb5TgsAes::parse(
        &format!("$krb5tgs$17$user$example.com$*HTTP/web*${data}"),
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(value.spn.as_deref(), Some("HTTP/web"));
    assert_eq!(value.salt, None);
    assert_eq!(value.effective_salt(), "EXAMPLE.COMuser");
}

#[test]
fn krb5pa_aes_selects_modes_by_etype_and_length() {
    let descriptor = registry::by_slug("krb5pa-aes").expect("registered");
    let parse =
        |input: String| registry::parse(descriptor, &input, &ParseOptions::default()).unwrap();
    let long = parse(format!("$krb5pa$18$user$REALM${}", "00".repeat(56)));
    assert_eq!(
        long.modes(),
        vec![
            omniex::Mode::Hashcat(19900),
            omniex::Mode::John("krb5pa-sha1")
        ]
    );
    let short = parse(format!("$krb5pa$17$user$REALM${}", "00".repeat(52)));
    assert_eq!(short.modes(), vec![omniex::Mode::Hashcat(19800)]);
    // hashcat needs a user and a realm; John reads the explicit salt.
    let anonymous = parse(format!("$krb5pa$17$$$salt${}", "00".repeat(56)));
    assert_eq!(anonymous.modes(), vec![omniex::Mode::John("krb5pa-sha1")]);
}

#[test]
fn krb5pa_aes_gives_john_the_salt_hashcat_derives() {
    let descriptor = registry::by_slug("krb5pa-aes").expect("registered");
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let data = "00".repeat(56);
    for (input, expected) in [
        (
            format!("$krb5pa$18$user$EXAMPLE.COM${data}"),
            format!("$krb5pa$18$user$EXAMPLE.COM$${data}"),
        ),
        (
            format!("$krb5pa$18$user$example.com${data}"),
            format!("$krb5pa$18$user$example.com$EXAMPLE.COMuser${data}"),
        ),
        (
            format!("$krb5pa$18$user$ad$AD.EXAMPLE.COMuser${data}"),
            format!("$krb5pa$18$user$ad$AD.EXAMPLE.COMuser${data}"),
        ),
    ] {
        let value = registry::parse(descriptor, &input, &ParseOptions::default()).unwrap();
        assert_eq!(value.render(&john).unwrap(), expected);
    }
}

#[test]
fn netntlmv1_formats_follow_the_responses_present() {
    let lm = "6e1ec36d3417ce9e09a4424309f116c4c991948daeb4adad";
    let nt = "35b62750e1b9b3205c50d6ba351092c12a1b9b3cdc65d44a";
    let ess = "ada06359242920a500000000000000000000000000000000";
    let nt_modes = [
        Mode::Hashcat(5500),
        Mode::Hashcat(27000),
        Mode::John("netntlm"),
        Mode::John("netntlm-naive"),
    ];
    let lm_modes = [Mode::John("netlm"), Mode::John("nethalflm")];
    let cases = [
        (lm, nt, [&nt_modes[..], &lm_modes[..]].concat()),
        (lm, "", lm_modes.to_vec()),
        ("", nt, nt_modes.to_vec()),
        (ess, nt, nt_modes.to_vec()),
        (nt, nt, nt_modes.to_vec()),
    ];
    let descriptor = registry::by_slug("netntlmv1").expect("registered");
    for (lm, nt, expected) in cases {
        let line = format!("user::DOMAIN:{lm}:{nt}:1122334455667788");
        let value = registry::parse(descriptor, &line, &ParseOptions::default()).expect("parses");
        assert_eq!(value.modes(), expected, "`{line}`");
    }
}

const WPA_EAPOL: &str = include_str!("fixtures/artifacts/wpa-pmkid/eapol.hash");

fn wpa(input: &str) -> Result<WpaPmkid, omniex::ParseError> {
    WpaPmkid::parse(input.trim_end(), &ParseOptions::default())
}

fn wpa_line(value: &WpaPmkid, tool: Tool) -> String {
    value
        .render(&RenderOptions {
            tool,
            ..RenderOptions::default()
        })
        .unwrap()
}

fn is_john_wpa(value: &WpaPmkid) -> bool {
    value.modes().contains(&Mode::John("wpapsk"))
}

/// The line with one `*` field replaced.
fn wpa_with(line: &str, index: usize, field: &str) -> String {
    let mut fields: Vec<&str> = line.trim_end().split('*').collect();
    fields[index] = field;
    fields.join("*")
}

#[test]
fn wpa_handshake_converts_between_the_tools() {
    let line = WPA_EAPOL.trim_end();
    let value = wpa(line).unwrap();
    assert_eq!(value.kind, 2);
    assert_eq!(value.essid, b"test-essid");
    assert_eq!(value.message_pair, Some(0));
    let frame = value.eapol.as_deref().unwrap();
    assert_eq!(value.station_nonce.unwrap(), frame[17..49]);
    assert_eq!(frame[81..97], [0; 16]);

    let john = wpa_line(&value, Tool::John);
    assert!(john.starts_with("$WPAPSK$test-essid#"));
    let back = wpa(&john).unwrap();
    assert_eq!(back.message_pair, None);
    assert_eq!(
        back,
        WpaPmkid {
            message_pair: None,
            ..value
        }
    );
    // John does not record whether the replay counters matched.
    assert_eq!(wpa_line(&back, Tool::Hashcat), wpa_with(line, 8, "80"));
}

#[test]
fn wpa_nonce_field_holds_the_receivers_nonce() {
    let mut frame = wpa(WPA_EAPOL).unwrap().eapol.unwrap();
    frame[6] |= 0x80;
    let line = wpa_with(WPA_EAPOL, 7, &omniex::format::hex(&frame));
    let line = wpa_with(&line, 8, "03");
    let value = wpa(&line).unwrap();
    assert_eq!(value.access_point_nonce.unwrap(), frame[17..49]);
    assert_eq!(wpa_line(&value, Tool::Hashcat), line);

    let value = WpaPmkid {
        access_point_nonce: Some([1; 32]),
        ..value
    };
    assert!(!value.modes().contains(&Mode::Hashcat(22000)));
    assert!(is_john_wpa(&value));
}

#[test]
fn wpa_pmkid_converts_between_the_tools() {
    let john = "2582a8281bf9d4308d6f5731d0e61c61*4604ba734d4e*89acf0e761f4*ed487162465a774bfba60eb603a39f3a";
    let value = wpa(john).unwrap();
    let hashcat = format!("WPA*01*{john}***");
    assert_eq!(wpa_line(&value, Tool::Hashcat), hashcat);
    assert_eq!(wpa(&hashcat).unwrap(), value);

    // Flag 2 marks an HMAC-SHA256 PMKID, which John does not compute.
    assert!(is_john_wpa(&wpa(&format!("{hashcat}01")).unwrap()));
    assert!(!is_john_wpa(&wpa(&format!("{hashcat}02")).unwrap()));
    assert!(!is_john_wpa(&wpa(&wpa_with(&hashcat, 5, "")).unwrap()));
}

#[test]
fn wpa_fast_transition_is_hashcat_only() {
    let mut frame = wpa(WPA_EAPOL).unwrap().eapol.unwrap();
    frame[6] = frame[6] & !7 | 3;
    let eapol = wpa_with(WPA_EAPOL, 7, &omniex::format::hex(&frame));
    let pmkid = "WPA*01*2582a8281bf9d4308d6f5731d0e61c61*4604ba734d4e*89acf0e761f4*ed48***";
    for line in [
        format!("{}*a1b2*6e6173*001122334455", wpa_with(pmkid, 1, "03")),
        format!("{}*a1b2*6e6173*001122334455", wpa_with(&eapol, 1, "04")),
    ] {
        let value = wpa(&line).unwrap();
        assert_eq!(value.mobility_domain, Some([0xa1, 0xb2]));
        assert_eq!(value.r0_key_holder.as_deref(), Some(&b"nas"[..]));
        assert_eq!(value.modes(), [Mode::Hashcat(22000), Mode::Hashcat(22001)]);
        assert_eq!(wpa_line(&value, Tool::Hashcat), line);
        if value.kind == 4 {
            let described = value.describe();
            assert!(described.iter().all(|entry| !entry.value.is_empty()));
            let names: Vec<_> = described.iter().map(|entry| entry.field.name).collect();
            assert_eq!(
                names,
                [
                    "kind",
                    "digest",
                    "access_point",
                    "station",
                    "essid",
                    "access_point_nonce",
                    "station_nonce",
                    "eapol",
                    "message_pair",
                    "mobility_domain",
                    "r0_key_holder",
                    "r1_key_holder"
                ]
            );
        }
    }
    let wrong_version = wpa_with(WPA_EAPOL, 1, "04") + "*a1b2*6e6173*001122334455";
    assert!(wpa(&wrong_version).is_err());
}

#[test]
fn wpa_john_essids_must_survive_johns_line_format() {
    for (essid, john) in [
        ("612362", true),
        ("c3bc", true),
        ("", true),
        ("613a62", false),
        ("610062", false),
        ("ff", false),
    ] {
        let value = wpa(&wpa_with(WPA_EAPOL, 5, essid)).unwrap();
        assert_eq!(is_john_wpa(&value), john, "{essid}");
        if john {
            let line = wpa_line(&value, Tool::John);
            assert_eq!(wpa(&line).unwrap().essid, value.essid);
        }
    }

    let mut frame = wpa(WPA_EAPOL).unwrap().eapol.unwrap();
    frame.resize(257, 0);
    let value = wpa(&wpa_with(WPA_EAPOL, 7, &omniex::format::hex(&frame))).unwrap();
    assert!(!is_john_wpa(&value));
    assert!(value.modes().contains(&Mode::Hashcat(22000)));
}

#[test]
fn wpa_rejects_what_the_loaders_reject() {
    let frame = wpa(WPA_EAPOL).unwrap().eapol.unwrap();
    let hex = |bytes: &[u8]| omniex::format::hex(bytes);
    let mut no_version = frame.clone();
    no_version[6] &= !7;
    let mut long = frame.clone();
    long.resize(513, 0);
    for (index, field) in [
        (1, "00".to_owned()),
        (1, "05".to_owned()),
        (1, "03".to_owned()),
        (1, "01".to_owned()),
        (2, "00".repeat(15)),
        (3, "00".repeat(5)),
        (4, "zz".repeat(6)),
        (5, "0".to_owned()),
        (5, "00".repeat(33)),
        (6, String::new()),
        (7, hex(&frame[..98])),
        (7, hex(&long)),
        (7, hex(&no_version)),
        (8, String::new()),
        (8, "0".to_owned()),
    ] {
        let line = wpa_with(WPA_EAPOL, index, &field);
        assert!(wpa(&line).is_err(), "{line}");
    }

    // hashcat masks the key version to two bits; John does not load version 6.
    let mut version = frame.clone();
    version[6] |= 4;
    let value = wpa(&wpa_with(WPA_EAPOL, 7, &hex(&version))).unwrap();
    assert!(!is_john_wpa(&value));

    let john = wpa_line(&wpa(WPA_EAPOL).unwrap(), Tool::John);
    let (_, handshake) = john.rsplit_once('#').unwrap();
    for line in [
        "$WPAPSK$".to_owned(),
        "$WPAPSK$payload".to_owned(),
        format!("$WPAPSK${handshake}"),
        format!("$WPAPSK${}#{handshake}", "a".repeat(33)),
        john[..john.len() - 1].to_owned(),
        format!("{john}."),
        john.replace('.', "="),
        "2582a8281bf9d4308d6f5731d0e61c61*4604ba734d4e*89acf0e761f4*".to_owned(),
        "2582a8281bf9d4308d6f5731d0e61c61*4604ba734d4e*89acf0e761f4".to_owned(),
    ] {
        assert!(wpa(&line).is_err(), "{line}");
    }

    // The last 26 characters hold the end of the key version and the MIC.
    let mut version = john.clone().into_bytes();
    let position = version.len() - 27;
    version[position] = b'z';
    assert!(wpa(std::str::from_utf8(&version).unwrap()).is_err());
}

#[test]
fn scram_verifiers_convert_between_the_tools() {
    let render = |value: &dyn omniex::HashValue, tool| {
        value.render(&RenderOptions {
            tool,
            ..RenderOptions::default()
        })
    };
    let opts = ParseOptions::default();

    let mongodb = "$mongodb-scram$*1*dXNlcg==*15000*qYaA1K1ZZSSpWfY+yqShlcTn0XVcrNipxiYCLQ==*QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8=";
    let value = ScramSha256::parse(mongodb, &opts).unwrap();
    assert_eq!(value.username.as_deref(), Some("user"));
    assert_eq!(value.modes()[0], Mode::Hashcat(40053));
    let john = render(&value, Tool::John).unwrap();
    assert_eq!(
        john,
        "$scram-pbkdf2-sha256$15000$qYaA1K1ZZSSpWfY+yqShlcTn0XVcrNipxiYCLQ==$QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8="
    );
    let value = ScramSha256::parse(&john, &opts).unwrap();
    assert_eq!(
        render(&value, Tool::Hashcat).unwrap(),
        mongodb.replace("dXNlcg==", "")
    );

    let postgres = "SCRAM-SHA-256$4096:IKfxzJ8Nq4PkLJCfgKcPmA==$iRw3qwTp18uaBnsTOEExbtgWdKeBMbSSnZvqD4sdqLQ=:hPciC1CcnBna3szR8Mf3MVc8t0W7QPbIHoMMrh4zRV0=";
    let value = ScramSha256::parse(postgres, &opts).unwrap();
    assert_eq!(value.modes()[0], Mode::Hashcat(40055));
    let john = render(&value, Tool::John).unwrap();
    assert_eq!(
        john,
        "$scram-pbkdf2-sha256$4096$IKfxzJ8Nq4PkLJCfgKcPmA==$hPciC1CcnBna3szR8Mf3MVc8t0W7QPbIHoMMrh4zRV0="
    );
    // Without the stored key, only MongoDB's 28-byte salts have a hashcat line.
    let value = ScramSha256::parse(&john, &opts).unwrap();
    assert!(render(&value, Tool::Hashcat).is_err());

    let value = ScramSha256 {
        salt: vec![0; 15],
        ..value
    };
    assert!(value.modes().is_empty());
}

#[test]
fn mongodb_scram_tools_store_different_keys() {
    let opts = ParseOptions::default();
    let john = "$scram$someadmin$10000$wf42AF7JaU1NSeBaSmkKzw==$H6A5RF0qz6DrcWNNX4xe+wIeVEw=";
    let value = MongodbScram::parse(john, &opts).unwrap();
    assert!(value.server_key.is_none());
    assert!(value.stored_key.is_some());
    assert!(
        value
            .modes()
            .iter()
            .all(|mode| !matches!(mode, Mode::Hashcat(_)))
    );
    let both = MongodbScram {
        server_key: Some([1; 20]),
        ..value
    };
    assert_eq!(both.modes().len(), 2);
    let colon = MongodbScram {
        username: "a:b".to_owned(),
        ..both
    };
    assert_eq!(colon.modes(), vec![Mode::Hashcat(24100)]);
}

#[test]
fn xmpp_scram_is_offered_only_where_the_salt_fits() {
    let line = |salt: usize| {
        format!(
            "$xmpp-scram$0$4096${salt}${}${}",
            "ab".repeat(salt),
            "0".repeat(40)
        )
    };
    let parse = |salt| XmppScram::parse(&line(salt), &ParseOptions::default());
    assert_eq!(parse(64).unwrap().modes().len(), 2);
    assert_eq!(parse(65).unwrap().modes(), vec![Mode::Hashcat(40052)]);
    assert!(parse(257).is_err());
}

/// Lines John or hashcat would refuse, checked per type.
#[test]
fn typed_john_formats_check_their_fields() {
    let hex = |bytes: usize| "0a".repeat(bytes);
    let cases: Vec<(&str, String, Vec<String>)> = vec![
        (
            "sasl-digest-md5",
            format!(
                "$DIGEST-MD5$user$realm$nonce$imap/host$cnonce$00000001$auth${}",
                hex(16)
            ),
            vec![
                format!(
                    "$DIGEST-MD5$user$realm$nonce$imap/host$cnonce$00000001$auth$authzid${}",
                    hex(16)
                ),
                format!(
                    "$DIGEST-MD5$user$realm$nonce$imap/host$cnonce$00000001$other${}",
                    hex(16)
                ),
                format!(
                    "$DIGEST-MD5$user$realm$nonce$imap/host$cnonce$00000001$auth${}",
                    hex(15)
                ),
                format!(
                    "$DIGEST-MD5$user$realm$nonce$imap/host$cnonce$1x$auth${}",
                    hex(16)
                ),
                format!(
                    "$DIGEST-MD5$user$realm$nonce$cnonce$00000001$auth${}",
                    hex(16)
                ),
            ],
        ),
        (
            "hdaa",
            format!(
                "$response${}$user$realm$GET$/$nonce$00000001$cnonce$auth",
                hex(16)
            ),
            vec![
                format!("$response${}$user$realm$GET$/", hex(16)),
                format!("$response${}$user$realm$GET$/$nonce$00000001", hex(16)),
                format!(
                    "$response${}$user$realm$GET$/$nonce$1$cnonce$auth$more",
                    hex(16)
                ),
                format!("$response${}$user$realm$GET$/$nonce", hex(15)),
                format!(
                    "$response${}${}$realm$GET$/$nonce",
                    hex(16),
                    "u".repeat(480)
                ),
            ],
        ),
        (
            "encfs",
            format!("$encfs$192*181474*0*20*{}*44*{}", hex(20), hex(44)),
            vec![
                format!("$encfs$64*181474*0*20*{}*44*{}", hex(20), hex(44)),
                format!("$encfs$320*181474*0*20*{}*44*{}", hex(20), hex(44)),
                format!("$encfs$192*181474*0*19*{}*44*{}", hex(20), hex(44)),
                format!("$encfs$192*181474*0*41*{}*44*{}", hex(41), hex(44)),
                format!("$encfs$192*181474*0*20*{}*129*{}", hex(20), hex(129)),
            ],
        ),
        (
            "enpass",
            format!("$enpass$1$100000${}", hex(1024)),
            vec![
                format!("$enpass$2$100000${}", hex(1024)),
                format!("$enpass$1$0${}", hex(1024)),
                format!("$enpass$1$100000${}", hex(1023)),
            ],
        ),
        (
            "eigrp",
            format!("$eigrp$3${}$1${}$1$10.0.0.1${}", hex(40), hex(12), hex(32)),
            vec![
                format!("$eigrp$1${}$0$x${}", hex(40), hex(16)),
                format!("$eigrp$2${}$2$x${}", hex(40), hex(16)),
                format!("$eigrp$2${}$0$x${}", hex(1025), hex(16)),
                format!("$eigrp$2${}$0$x${}", hex(40), hex(20)),
                format!("$eigrp$2${}$0$x$1$1.1${}", hex(40), hex(16)),
            ],
        ),
        (
            "django-scrypt",
            format!("scrypt$NBGmaGIXijJW$14$8$1$64${}==", "A".repeat(86)),
            vec![
                format!("scrypt${}$14$8$1$64${}==", "s".repeat(33), "A".repeat(86)),
                format!("scrypt$salt$x$8$1$64${}==", "A".repeat(86)),
                format!("scrypt$salt$14$8$1$32${}==", "A".repeat(86)),
                "scrypt$salt$14$8$1$64$AAAA".to_owned(),
            ],
        ),
        (
            "lotus6",
            "(GqnUDNNGNUz5HRoelmLU)".to_owned(),
            vec![
                "(HqnUDNNGNUz5HRoelmLU)".to_owned(),
                "(GqnUDNNGNUz5HRoelmL)".to_owned(),
                "(GqnUDNNGNUz5HRoelm*U)".to_owned(),
                "(GqnUDNNGNUz5HRoelmLUU".to_owned(),
            ],
        ),
        (
            "lotus8",
            "(HsjFebq0Kh9kH7aAZYc7kY30mC30mC3KmC30mCluagXrvWKj1)".to_owned(),
            vec![
                "(GsjFebq0Kh9kH7aAZYc7kY30mC30mC3KmC30mCluagXrvWKj1)".to_owned(),
                "(HsjFebq0Kh9kH7aAZYc7kYzzzzzzzzzzzzzzzzluagXrvWKj1)".to_owned(),
                "(HsjFebq0Kh9kH7aAZYc7kY30mC30mC3KmC30mCluagXrvWKj)".to_owned(),
            ],
        ),
        (
            "keplr",
            format!("$keplr${}*{}*{}", hex(32), hex(100), hex(32)),
            vec![
                format!("$keplr${}*{}*{}", hex(31), hex(100), hex(32)),
                format!("$keplr${}*{}*{}", hex(32), hex(257), hex(32)),
                format!("$keplr${}*{}*{}", hex(32), hex(100), hex(33)),
                format!("$keplr${}*{}", hex(32), hex(100)),
            ],
        ),
        (
            "keyring",
            format!("$keyring${}*3221*16*0*{}", hex(8), hex(16)),
            vec![
                format!("$keyring${}*3221*16*0*{}", hex(7), hex(16)),
                format!("$keyring${}*0*16*0*{}", hex(8), hex(16)),
                format!("$keyring${}*3221*32*0*{}", hex(8), hex(16)),
                format!("$keyring${}*3221*15*0*{}", hex(8), hex(15)),
                format!("$keyring${}*3221*16*x*{}", hex(8), hex(16)),
            ],
        ),
        (
            "keystore",
            format!("$keystore$0$24${}${}$1$40${}", hex(24), hex(20), hex(40)),
            vec![
                format!("$keystore$2$24${}${}$1$40${}", hex(24), hex(20), hex(40)),
                format!("$keystore$0$23${}${}$1$40${}", hex(24), hex(20), hex(40)),
                format!("$keystore$0$24${}${}$1$40${}", hex(24), hex(19), hex(40)),
                format!("$keystore$0$24${}${}$2$40${}", hex(24), hex(20), hex(40)),
                format!("$keystore$1$24${}${}$0$0$", hex(24), hex(20)),
                format!("$keystore$0$24${}${}$0$4${}", hex(24), hex(20), hex(4)),
            ],
        ),
        (
            "keystore",
            format!("$keystore$0$24${}${}$0$0$", hex(24), hex(20)),
            vec![],
        ),
        (
            "monero",
            format!("$monero$1*{}", hex(32)),
            vec![
                format!("$monero$2*{}", hex(32)),
                format!("$monero$0*{}", hex(31)),
                format!("$monero$0*{}", hex(4097)),
            ],
        ),
        (
            "krb5-legacy",
            format!("$krb5$user$REALM${}", hex(228)),
            vec![
                format!("$krb5$user$REALM${}", hex(227)),
                format!("$krb5$$REALM${}", hex(228)),
                format!("$krb5$user$${}", hex(228)),
                format!(
                    "$krb5$user$RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR${}",
                    hex(228)
                ),
            ],
        ),
        (
            "geli",
            format!("$geli$0$7$22$128$0$1$256${}${}", hex(64), hex(384)),
            vec![
                format!("$geli$1$7$22$128$0$1$256${}${}", hex(64), hex(384)),
                format!("$geli$0$8$22$128$0$1$256${}${}", hex(64), hex(384)),
                format!("$geli$0$7$2$128$0$1$256${}${}", hex(64), hex(384)),
                format!("$geli$0$7$22$192$0$1$256${}${}", hex(64), hex(384)),
                format!("$geli$0$7$22$128$0$1$2147483648${}${}", hex(64), hex(384)),
                format!("$geli$0$7$22$128$0$1$256${}${}", hex(63), hex(384)),
                format!("$geli$0$7$22$128$0$1$256${}${}", hex(64), hex(383)),
            ],
        ),
        (
            "pkcs12",
            format!("$pfxng$224$28$2048$8${}${}${}", hex(8), hex(40), hex(28)),
            vec![
                format!("$pfxng$2$20$2048$8${}${}${}", hex(8), hex(40), hex(20)),
                format!("$pfxng$1$32$2048$8${}${}${}", hex(8), hex(40), hex(20)),
                format!("$pfxng$1$20$0$8${}${}${}", hex(8), hex(40), hex(20)),
                format!("$pfxng$1$20$2048$9${}${}${}", hex(8), hex(40), hex(20)),
                format!("$pfxng$1$20$2048$8${}${}${}", hex(8), hex(40), hex(32)),
                format!("$pkcs12$1$2048$8${}$39${}${}", hex(8), hex(40), hex(20)),
            ],
        ),
        (
            "pem-private-key",
            format!("$PEM$1$1${}$2048${}$40${}", hex(8), hex(8), hex(40)),
            vec![
                format!("$PEM$3$1${}$2048${}$40${}", hex(8), hex(8), hex(40)),
                format!("$PEM$1$5${}$2048${}$48${}", hex(8), hex(16), hex(48)),
                format!("$PEM$1$1${}$2048${}$40${}", hex(8), hex(16), hex(40)),
                format!("$PEM$1$2${}$2048${}$40${}", hex(8), hex(16), hex(40)),
                format!("$PEM$1$1${}$2048${}$40${}", hex(7), hex(8), hex(40)),
                format!("$PEM$1$1${}$2048${}$41${}", hex(8), hex(8), hex(40)),
                format!("$PEM$1$1${}$2048${}$24${}", hex(8), hex(8), hex(24)),
                format!(
                    "$PEM$2$pbkdf2$sha512$des_ede3$1${}$2048${}$40${}",
                    hex(8),
                    hex(8),
                    hex(40)
                ),
            ],
        ),
        (
            "openssl-enc",
            format!(
                "$openssl$1$2$8${}${}$0$48${}$1$known $ text",
                hex(8),
                hex(16),
                hex(48)
            ),
            vec![
                format!("$openssl$2$0$8${}${}$1$0", hex(8), hex(16)),
                format!("$openssl$0$3$8${}${}$1$0", hex(8), hex(16)),
                format!("$openssl$0$0$17${}${}$1$0", hex(17), hex(16)),
                format!("$openssl$0$0$8${}${}$1$0", hex(8), hex(33)),
                format!("$openssl$0$0$8${}${}$2$0", hex(8), hex(16)),
                format!("$openssl$0$0$8${}${}$0$47${}$0", hex(8), hex(16), hex(48)),
                format!("$openssl$0$0$8${}${}$1$3$x", hex(8), hex(16)),
                format!("$openssl$0$0$8${}${}$1", hex(8), hex(16)),
            ],
        ),
        (
            "openssl-enc",
            format!("$openssl$0$0$8${}${}$1$2$90", hex(8), hex(16)),
            vec![],
        ),
        (
            "openvms",
            "$V$p1UQjRZKulr-Z25g5lJ-------".to_owned(),
            vec![
                "$V$p1UQjRZKulr-Z25g5lJ------".to_owned(),
                "$V$p1UQjRZKulr*Z25g5lJ-------".to_owned(),
                "$V$p1UQjRZKul----------------".to_owned(),
            ],
        ),
        (
            "ospf",
            format!("$ospf$2${}${}", hex(44), hex(32)),
            vec![
                format!("$ospf$5${}${}", hex(44), hex(32)),
                format!("$ospf$1${}${}", hex(44), hex(32)),
                format!("$ospf$2${}${}", hex(815), hex(32)),
                format!("$ospf$2${}", hex(44)),
            ],
        ),
        (
            "padlock",
            format!(
                "$padlock$1$10000$64$16${}${}$16${}$10${}",
                hex(16),
                hex(16),
                hex(16),
                hex(10)
            ),
            vec![
                format!(
                    "$padlock$1$10000$72$16${}${}$16${}$10${}",
                    hex(16),
                    hex(16),
                    hex(16),
                    hex(10)
                ),
                format!(
                    "$padlock$1$10000$64$65${}${}$16${}$10${}",
                    hex(65),
                    hex(16),
                    hex(16),
                    hex(10)
                ),
                format!(
                    "$padlock$1$10000$64$16${}${}$16${}$10${}",
                    hex(16),
                    hex(15),
                    hex(16),
                    hex(10)
                ),
                format!(
                    "$padlock$1$10000$64$16${}${}$129${}$10${}",
                    hex(16),
                    hex(16),
                    hex(129),
                    hex(10)
                ),
                format!(
                    "$padlock$1$10000$64$16${}${}$16${}$11${}",
                    hex(16),
                    hex(16),
                    hex(16),
                    hex(10)
                ),
            ],
        ),
        (
            "palshop",
            "$palshop$68b11ee90ed17ef14aa0f51af494c2c63ad7d281a9888cb593e".to_owned(),
            vec![
                "$palshop$68b11ee90ed17ef14aa0f51af494c2c63ad7d281a9888cb593".to_owned(),
                "68B11ee90ed17ef14aa0f51af494c2c63ad7d281a9888cb593e".to_owned(),
            ],
        ),
        (
            "oracle-h",
            "O$SYSTEM#9EEDFA0AD26C6D52".to_owned(),
            vec![
                "O$SYSTEM#9EEDFA0AD26C6D5".to_owned(),
                "O$#9EEDFA0AD26C6D52".to_owned(),
                "O$SYSTEM".to_owned(),
                "9EEDFA0AD26C6D52:UUUUUUUUUUUUUUUUUUUUUUUUUUUUUUU".to_owned(),
            ],
        ),
        (
            "oracle-sha1",
            "5FDAB69F543563582BA57894FE1C1361FB8ED57B903603F2C52ED1B4D642".to_owned(),
            vec![
                "5FDAB69F543563582BA57894FE1C1361FB8ED57B903603F2C52ED1B4D6".to_owned(),
                "$oracle11$5FDAB69F".to_owned(),
            ],
        ),
        (
            "oracle-t",
            format!("$oracle12c${}", hex(80)),
            vec![format!("$oracle12c${}", hex(79)), hex(81)],
        ),
        ("pgpwde", format!("$pgpwde$0*9*100*17*{}*{}", hex(16), hex(128)), vec![format!("$pgpwde$0*8*100*17*{}*{}", hex(16), hex(128)), format!("$pgpwde$0*9*101*17*{}*{}", hex(16), hex(128)), format!("$pgpwde$0*9*100*17*{}*{}", hex(15), hex(128)), format!("$pgpwde$0*9*100*17*{}*{}", hex(16), hex(127))]),
        ("putty", format!("$putty$1*16*1*0*{}*40*{}*32*{}*ssh-rsa*aes256-cbc*a comment", hex(20), hex(40), hex(32)), vec![format!("$putty$2*16*1*0*{}*40*{}*32*{}*a*b*c", hex(20), hex(40), hex(32)), format!("$putty$1*8*1*0*{}*40*{}*32*{}*a*b*c", hex(20), hex(40), hex(32)), format!("$putty$1*16*2*0*{}*40*{}*32*{}*a*b*c", hex(20), hex(40), hex(32)), format!("$putty$1*16*1*0*{}*40*{}*32*{}*a*b*c", hex(19), hex(40), hex(32)), format!("$putty$1*16*1*0*{}*41*{}*32*{}*a*b*c", hex(20), hex(40), hex(32)), format!("$putty$1*16*1*0*{}*40*{}*31*{}*a*b*c", hex(20), hex(40), hex(31)), format!("$putty$1*16*1*0*{}*40*{}*32*{}", hex(20), hex(40), hex(32)), format!("$putty$1*16*1*0*{}*40*{}*32*{}*aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*b*c", hex(20), hex(40), hex(32))]),
        ("putty", format!("$putty$1*16*0*1*{}*40*{}*32*{}", hex(20), hex(40), hex(32)), vec![format!("$putty$1*16*0*1*{}*40*{}*32*{}*ssh-rsa", hex(20), hex(40), hex(32))]),
        ("racf-kdfaes", "$racf$*USER1*E7D7E66D0001800000090032001000100000000000000000000000000000000000000000000000000000000000000000".to_owned(), vec!["$racf$*USER1*E7D7E66D00018000000900320010001000000000000000000000000000000000000000000000000000000000000000".to_owned(), "$racf$*LONGUSER1*E7D7E66D0001800000090032001000100000000000000000000000000000000000000000000000000000000000000000".to_owned(), "$racf$*USER1*E7D7E66D0001400000090032001000100000000000000000000000000000000000000000000000000000000000000000".to_owned(), "$racf$*USER1*E7D7E66D0001800000000032001000100000000000000000000000000000000000000000000000000000000000000000".to_owned()]),
        ("restic", format!("$restic$scrypt*8192*8*1*{}*{}", hex(64), hex(160)), vec![format!("$restic$pbkdf2*8192*8*1*{}*{}", hex(64), hex(160)), format!("$restic$scrypt*8191*8*1*{}*{}", hex(64), hex(160)), format!("$restic$scrypt*8192*0*1*{}*{}", hex(64), hex(160)), format!("$restic$scrypt*8192*8*1*{}*{}", hex(63), hex(160)), format!("$restic$scrypt*8192*8*1*{}*{}", hex(64), hex(159))]),
        ("rsvp", format!("$rsvp$2${}${}", hex(60), hex(20)), vec![format!("$rsvp$7${}${}", hex(60), hex(20)), format!("$rsvp$1${}${}", hex(60), hex(20)), format!("$rsvp$2${}${}", hex(8192), hex(20)), format!("$rsvp$2${}", hex(60))]),
        ("siemens-s7", format!("$siemens-s7$1${}${}", hex(20), hex(20)), vec![format!("$siemens-s7$2${}${}", hex(20), hex(20)), format!("$siemens-s7$1${}${}", hex(19), hex(20)), format!("$siemens-s7$1${}${}", hex(20), hex(21))]),
        ("gost94crypt", "$gost94hash$rounds=1000$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), vec!["$gost94hash$rounds=x$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost94hash$rounds=0$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost94hash$sssssssssssssssss$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost94hash$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost94hash$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-".to_owned(), "$gost94hash$salt".to_owned()]),
        ("streebog256crypt", "$gost12256hash$rounds=1000$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), vec!["$gost12256hash$rounds=x$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost12256hash$rounds=0$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost12256hash$sssssssssssssssss$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost12256hash$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost12256hash$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-".to_owned(), "$gost12256hash$salt".to_owned()]),
        ("gost12512crypt", "$gost12512hash$rounds=1000$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), vec!["$gost12512hash$rounds=x$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost12512hash$rounds=0$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost12512hash$sssssssssssssssss$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost12512hash$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$gost12512hash$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-".to_owned(), "$gost12512hash$salt".to_owned()]),
        ("sm3crypt", "$sm3$rounds=1000$salt$...........................................".to_owned(), vec!["$sm3$rounds=x$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$sm3$sssssssssssssssssssss$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(), "$sm3$salt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa+".to_owned()]),
        ("virtualbox", format!("$vdi$aes-xts128$sha256$2000$3000$32$32${}${}${}${}", hex(32), hex(32), hex(32), hex(32)), vec![format!("$vdi$aes-xts192$sha256$2000$3000$32$32${}${}${}${}", hex(32), hex(32), hex(32), hex(32)), format!("$vdi$aes-xts128$sha1$2000$3000$32$32${}${}${}${}", hex(32), hex(32), hex(32), hex(32)), format!("$vdi$aes-xts128$sha256$2000$3000$64$32${}${}${}${}", hex(32), hex(32), hex(32), hex(32)), format!("$vdi$aes-xts128$sha256$0$3000$32$32${}${}${}${}", hex(32), hex(32), hex(32), hex(32)), format!("$vdi$aes-xts128$sha256$2000$3000$32$32${}${}${}${}${}", hex(32), hex(32), hex(32), hex(32), hex(1)), format!("$vbox$0$2000${}$9${}$3000${}${}", hex(32), hex(32), hex(32), hex(32)), format!("$vbox$1$2000${}$8${}$3000${}${}", hex(32), hex(32), hex(32), hex(32))]),
        ("vmware-vmx", format!("$vmx$1$0$0$10000${}${}", hex(16), hex(116)), vec![format!("$vmx$1$1$0$10000${}${}", hex(16), hex(116)), format!("$vmx$1$0$0$10000${}${}", hex(15), hex(116)), format!("$vmx$1$0$0$10000${}${}", hex(16), hex(32)), format!("$vmx$0$10000${}${}", hex(16), hex(33)), format!("$vmx$0$0${}${}", hex(16), hex(32))]),
        ("strip", format!("$strip$*{}", hex(1024)), vec![format!("$strip$*{}", hex(1023)), format!("$strip${}", hex(1024))]),
        ("sybase-prop", format!("0x2905{}", hex(28)), vec![format!("0x2905{}", hex(27)), format!("2905{}", hex(28))]),
        ("tezos", format!("$tezos$1*2048*put guide*a@example.org*tz1abc*a19f{}", hex(20)), vec![format!("$tezos$2*2048*put guide*a@example.org*tz1abc*a19f{}", hex(20)), format!("$tezos$1*2048*put guide*a@example.org*tz1abc*b19f{}", hex(20)), format!("$tezos$1*2048*wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww*a@example.org*tz1abc*a19f{}", hex(20)), format!("$tezos$1*2048*put guide*a@example.org*tz1abc*a19f{}", hex(21))]),
        ("adxcrypt", "$adxcrypt$54886955".to_owned(), vec!["$adxcrypt$5488695".to_owned(), "$adxcrypt$5488695g".to_owned()]),
        ("bfegg", "+9F93o1OxwgK1".to_owned(), vec!["+9F93o1OxwgK".to_owned(), "9F93o1OxwgK1a".to_owned(), "+9F93o1OxwgK*".to_owned()]),
        ("bks", format!("$bks$1$2$160$1141$20${}${}${}", hex(20), hex(40), hex(20)), vec![format!("$bks$2$2$160$1141$20${}${}${}", hex(20), hex(40), hex(20)), format!("$bks$0$3$160$1141$20${}${}${}", hex(20), hex(40), hex(20)), format!("$bks$0$1$20$1141$21${}${}${}", hex(21), hex(40), hex(20)), format!("$bks$0$1$20$1141$20${}${}${}", hex(20), hex(8193), hex(20)), format!("$bks$0$1$20$1141$20${}${}${}", hex(20), hex(40), hex(19))]),
        ("dashlane", format!("$dashlane$1*{}*96*{}", hex(32), hex(96)), vec![format!("$dashlane$0*{}*96*{}", hex(32), hex(96)), format!("$dashlane$1*{}*96*{}", hex(31), hex(96)), format!("$dashlane$1*{}*95*{}", hex(32), hex(96)), format!("$dashlane$1*{}*513*{}", hex(32), hex(513))]),
        ("dahua-md5", "$dahua$4WzwxXxM".to_owned(), vec!["$dahua$4WzwxXx".to_owned(), "$dahua$4Wzwx-xM".to_owned()]),
        ("bsdi-crypt", "_J9..rasmBYk8r9AiWNc".to_owned(), vec!["_....rasmBYk8r9AiWNc".to_owned(), "J9..rasmBYk8r9AiWNca".to_owned(), "_J9..rasmBYk8r9AiWN-".to_owned()]),
        ("afs", "$K4$e35e9294ecef926d,0123".to_owned(), vec!["$K4$e35e9294ecef926c,0123".to_owned(), "$K4$e35e9294ecef92,0123".to_owned(), "$K4$e35e9294ecef926d".to_owned()]),
        ("blackberry-es10", "$bbes10$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$DB1C19C0".to_owned(), vec!["$bbes10$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$DB1C19C0".to_owned(), "$bbes10$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$".to_owned(), "$bbes10$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$sssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssss".to_owned()]),
        ("clipperz", "$clipperz$5b18d$salt*user".to_owned(), vec!["$clipperz$555555555555555555555555555555555555555555555555555555555555555555$salt*user".to_owned(), "$clipperz$5g$salt*user".to_owned(), "$clipperz$5b18d$salt".to_owned(), "$clipperz$5b18d$salt*a*b".to_owned()]),
        ("cryptosafe", "$cryptosafe$1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(), vec!["$cryptosafe$1$AAAAAAAAAAAAAAAAAAAAAA==".to_owned(), "$cryptosafe$1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()]),
        ("hsrp", format!("$hsrp${}${}", hex(50), hex(16)), vec![format!("$hsrp${}${}", hex(50), hex(15)), format!("$hsrp${}${}", hex(2049), hex(16)), format!("$hsrp${}", hex(16))]),
        ("ipb2", format!("$IPB2${}${}", hex(5), hex(16)), vec![format!("$IPB2${}${}", hex(4), hex(16)), format!("$IPB2${}${}", hex(5), hex(17))]),
        ("iterated-sha1", format!("$sisha1$1024${}", hex(28)), vec![format!("$sisha1$0${}", hex(28)), format!("$sisha1$1048577${}", hex(28)), format!("$sisha1$1024${}", hex(19)), format!("$sisha1$1024${}", hex(37))]),
        ("krb4", format!("$af$UMICH.EDU${}", hex(16)), vec![format!("$af$${}", hex(16)), format!("$k4$UMICH.EDU${}", hex(16)), format!("$af$UMICH.EDU${}", hex(15)), format!("$af$RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR${}", hex(16))]),
        ("krb4", format!("$k4$${}", hex(16)), vec![]),
        ("leet", format!("salt${}", hex(64)), vec![format!("${}", hex(64)), format!("salt${}", hex(63)), format!("sssssssssssssssssssssssssssssssss${}", hex(64))]),
        ("net-ah", format!("$net-ah$0${}${}", hex(64), hex(12)), vec![format!("$net-ah$1${}${}", hex(64), hex(12)), format!("$net-ah$0${}${}", hex(1501), hex(12)), format!("$net-ah$0${}${}", hex(64), hex(16))]),
        ("net-sha1", format!("$netsha1${}${}", hex(32), hex(20)), vec![format!("$netsha1${}${}", hex(1501), hex(20)), format!("$netsha1${}${}", hex(32), hex(16))]),
        ("mongodb-legacy", format!("$mongodb$1$sa${}${}", hex(8), hex(16)), vec![format!("$mongodb$0$sa${}${}", hex(8), hex(16)), format!("$mongodb$1$sa${}", hex(16)), format!("$mongodb$9$sa${}", hex(16)), format!("$mongodb$+0$sa${}", hex(16)), format!("$mongodb$1$sa${}${}", hex(7), hex(16)), format!("$mongodb$0${}${}", "u".repeat(128), hex(16)), format!("$mongodb$0$sa${}$", hex(16))]),
        ("andotp", format!("$andotp$0*{}*{}*{}", hex(12), hex(2), hex(16)), vec![format!("$andotp$1*{}*{}*{}", hex(12), hex(2), hex(16)), format!("$andotp$0*{}*{}*{}", hex(11), hex(2), hex(16)), format!("$andotp$0*{}*{}*{}", hex(12), hex(1), hex(16)), format!("$andotp$0*{}*{}*{}", hex(12), hex(2), hex(15))]),
        ("chap", format!("$chap$2*{}*{}", hex(128), hex(16)), vec![format!("$chap$2*{}*{}", hex(129), hex(16)), format!("$chap$256*{}*{}", hex(16), hex(16)), format!("$chap$2*{}*{}", hex(16), hex(15))]),
        ("axcrypt1", format!("$axcrypt$*1*20000*{}*{}*{}", hex(16), hex(24), hex(6)), vec![format!("$axcrypt$*2*20000*{}*{}", hex(16), hex(24)), format!("$axcrypt$*1*0*{}*{}", hex(16), hex(24)), format!("$axcrypt$*1*20000*{}*{}", hex(16), hex(23)), format!("$axcrypt$*1*20000*{}*{}*", hex(16), hex(24)), format!("$axcrypt$*1*20000*{}*{}*0a*0a", hex(16), hex(24))]),
        ("ecryptfs", format!("$ecryptfs$0$1${}${}", hex(8), hex(8)), vec![format!("$ecryptfs$1$1${}${}", hex(8), hex(8)), format!("$ecryptfs$0$0${}${}", hex(8), hex(8)), format!("$ecryptfs$0${}", hex(7)), format!("$ecryptfs$0$1${}", hex(8)), format!("$ecryptfs$0$1${}${}$", hex(8), hex(8))]),
        ("skey", "sha1 0042 luky451002  d4f0b50e17b29310".to_owned(), vec!["sha2 0042 luky451002  d4f0b50e17b29310".to_owned(), "sha1 luky451002  d4f0b50e17b29310".to_owned(), "+042 luky451002  d4f0b50e17b29310".to_owned(), "0042 luky451002  d4f0b50e17b293".to_owned(), "0042 luky451002  d4f0b50e17b29310 x".to_owned(), format!("0042 {}  d4f0b50e17b29310", "s".repeat(33))]),
        ("qnx-md5", format!("@m,98@{}@abcd1234", hex(16)), vec![format!("@m98@{}@abcd1234", hex(16)), format!("@m,@{}@abcd1234", hex(16)), format!("@m,0@{}@abcd1234", hex(16)), format!("@s@{}@abcd1234", hex(16)), format!("@m@{}@", hex(16)), format!("@m@{}@{}", hex(16), hex(17)), format!("@m@{}@xyz", hex(16))]),
        ("qnx-sha256", format!("@s,98@{}@abcd1234", hex(32)), vec![format!("@s@{}@abcd1234", hex(31))]),
        ("qnx-sha512", format!("@S,98@{}@abcd1234", hex(64)), vec![format!("@S@{}@abcd1234", hex(63))]),
        ("iterated-sha256", format!("$sisha256$1${}", hex(36)), vec![format!("$sisha256$0${}", hex(36)), format!("$sisha256$1048577${}", hex(36)), format!("$sisha256$1${}", hex(31)), format!("$sisha256$1${}", hex(97)), hex(63)]),
        ("pgp", format!("$gpg$*1*1*8*00*3*255*2*3*8*{}*65536*{}*256*{}", hex(8), hex(8), hex(256)), vec![format!("$gpg$*1*1*8*00*3*255*2*3*8*{}*65536*{}", hex(8), hex(8)), format!("$gpg$*1*1*8*00*3*254*2*3*8*{}*65536*{}*1*0a", hex(8), hex(8)), format!("$gpg$*1*1*8*00*3*255*2*3*8*{}*65536*{}*513*{}", hex(8), hex(8), hex(513)), format!("$gpg$*17*1*8*00*1*255*2*3*8*{}*0*{}*1*0a*1*0a*1*0a", hex(8), hex(8)), format!("$gpg$*1*1*8*00*0*255*2*3*8*{}", hex(8)), format!("$gpg$*1*1*8*00*0*254*2*3*8*{}*0*{}", hex(8), hex(8))]),
        ("crc32c", "$crc32c$00000000.98a61e94".to_owned(), vec!["$crc32c$00000000:98a61e94".to_owned(), "$crc32c$000000.98a61e94".to_owned()]),
        ("ospf-md5", format!("$netmd5${}${}", hex(44), hex(16)), vec![format!("$netmd5${}${}", hex(44), hex(20)), format!("$netmd5${}", hex(44))]),
        ("nk", format!("$nk$*{}*#1{}", hex(20), hex(16)), vec![format!("$nk$*{}*#1{}", hex(19), hex(16)), format!("$nk$*{}*1{}", hex(20), hex(16)), format!("$nk$*{}*#g{}", hex(20), hex(16)), format!("$nk$*{}*#1{}", hex(20), hex(15))]),
        ("o3logon", "$o3logon$scott$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned(), vec!["$o3logon$scott$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned(), "$o3logon$scott$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned(), "$o3logon$scott$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned(), "$o3logon$uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned()]),
        ("o5logon", "$o5logon$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned(), vec!["$o5logon$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A".to_owned(), "$o5logon$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A".to_owned(), "$o5logon$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned(), "$o5logon$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A*0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned()]),
        ("o10glogon", "$o10glogon$scott$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned(), vec!["$o10glogon$scott$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned(), "$o10glogon$scott$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$".to_owned(), "$o10glogon$scott$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A$0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A".to_owned()]),
        ("rakp", format!("$rakp${}${}", hex(62), hex(20)), vec![format!("$rakp${}${}", hex(55), hex(20)), format!("$rakp${}${}", hex(120), hex(20)), format!("$rakp${}${}", hex(62), hex(24))]),
        ("sappse", format!("$pse$1$2048$8${}$0$$16${}", hex(8), hex(16)), vec![format!("$pse$2$2048$8${}$0$$16${}", hex(8), hex(16)), format!("$pse$1$0$8${}$0$$16${}", hex(8), hex(16)), format!("$pse$1$2048$9${}$0$$16${}", hex(8), hex(16)), format!("$pse$1$2048$8${}$0$$11${}", hex(8), hex(12)), format!("$pse$1$2048$8${}$0$$136${}", hex(8), hex(136))]),
        ("signal", format!("$signal$1$6024${}${}${}${}", hex(16), hex(16), hex(108), hex(20)), vec![format!("$signal$2$6024${}${}${}${}", hex(16), hex(16), hex(108), hex(20)), format!("$signal$1$6024${}${}${}${}", hex(15), hex(16), hex(108), hex(20)), format!("$signal$1$6024${}${}${}${}", hex(16), hex(16), hex(129), hex(20)), format!("$signal$1$6024${}${}${}${}", hex(16), hex(16), hex(16), hex(20))]),
        ("tcp-md5", format!("$tcpmd5${}${}", hex(36), hex(16)), vec![format!("$tcpmd5${}${}", hex(1501), hex(16)), format!("$tcpmd5${}${}", hex(36), hex(20))]),
        ("vtp", format!("$vtp$2$20${}$80${}${}", hex(20), hex(80), hex(16)), vec![format!("$vtp$3$20${}$80${}${}", hex(20), hex(80), hex(16)), format!("$vtp$2$21${}$80${}${}", hex(20), hex(80), hex(16)), format!("$vtp$2$20${}$137${}${}", hex(20), hex(137), hex(16)), format!("$vtp$2$20${}$80$ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff${}", hex(20), hex(16)), format!("$vtp$2$20${}$80${}${}", hex(20), hex(80), hex(15))]),
        ("wowsrp", "$WoWSRP$6D00CD$73616C74*SOLAR".to_owned(), vec!["$WoWSRP$6D00CD$73616C74".to_owned(), "$WoWSRP$66666666666666666666666666666666666666666666666666666666666666666$73616C74*SOLAR".to_owned(), "$WoWSRP$6D00CD$736*SOLAR".to_owned(), "$WoWSRP$6D00CD$73616C74*UUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUU".to_owned()]),
        ("kwallet", format!("$kwallet$88${}$1$56${}$50000", hex(65), hex(56)), vec![format!("$kwallet$87${}", hex(65)), format!("$kwallet$56${}", hex(56)), format!("$kwallet$88${}", hex(66)), format!("$kwallet$88${}$2$56${}$50000", hex(65), hex(56)), format!("$kwallet$88${}$1$55${}$50000", hex(65), hex(56)), format!("$kwallet$88${}$1$56${}$0", hex(65), hex(56)), format!("$kwallet$88${}$1$56${}", hex(65), hex(56))]),
        ("kwallet", format!("$kwallet$88${}", hex(88)), vec![]),
        ("openbsd-softraid", format!("$openbsd-softraid$16${}${}${}$3", hex(128), hex(2048), hex(20)), vec![format!("$openbsd-softraid$0${}${}${}$3", hex(128), hex(2048), hex(20)), format!("$openbsd-softraid$16${}${}${}$3", hex(127), hex(2048), hex(20)), format!("$openbsd-softraid$16${}${}${}$3", hex(128), hex(2047), hex(20)), format!("$openbsd-softraid$16${}${}${}$2", hex(128), hex(2048), hex(20))]),
        ("itunes-backup", format!("$itunes_backup$*10*{}*10000*{}*1000*{}", hex(40), hex(20), hex(20)), vec![format!("$itunes_backup$*8*{}*10000*{}**", hex(40), hex(20)), format!("$itunes_backup$*9*{}*10000*{}**", hex(39), hex(20)), format!("$itunes_backup$*9*{}*10000*{}*1000*{}", hex(40), hex(20), hex(20)), format!("$itunes_backup$*10*{}*10000*{}**", hex(40), hex(20)), format!("$itunes_backup$*9*{}*10000*{}", hex(40), hex(20))]),
        ("electrum", format!("$electrum$1*{}*{}", hex(16), hex(16)), vec![format!("$electrum$6*{}*{}", hex(16), hex(16)), format!("$electrum$1*{}*{}", hex(15), hex(16)), format!("$electrum$1*{}*{}", hex(16), hex(32)), format!("$electrum$1*{}*{}*{}", hex(16), hex(16), hex(32)), format!("$electrum$4*02{}*{}", hex(32), hex(64)), format!("$electrum$4*04{}*{}*{}", hex(32), hex(64), hex(32))]),
        ("electrum", format!("$electrum$4*02{}*{}*{}", hex(32), hex(64), hex(32)), vec![]),
        ("encdatavault-pbkdf2", format!("$encdv-pbkdf2$1$1${}${}$32${}$1000", hex(8), hex(8), hex(32)), vec![format!("$encdv-pbkdf2$1$1${}${}$31${}$1000", hex(8), hex(8), hex(32)), format!("$encdv-pbkdf2$3$1${}${}$32${}$1000", hex(8), hex(8), hex(32))]),
        ("pdf", format!("$pdf$5*6*256*-1028*1*16*{}*48*{}*48*{}*32*{}*32*{}", hex(16), hex(48), hex(48), hex(32), hex(32)), vec![format!("$pdf$5*6*256*-1028*1*16*{}*47*{}*48*{}*32*{}*32*{}", hex(16), hex(48), hex(48), hex(32), hex(32)), format!("$pdf$5*6*257*-1028*1*16*{}*48*{}*48*{}*32*{}*32*{}", hex(16), hex(48), hex(48), hex(32), hex(32)), format!("$pdf$5*6*36*-1028*1*16*{}*48*{}*48*{}*32*{}*32*{}", hex(16), hex(48), hex(48), hex(32), hex(32)), format!("$pdf$5*6*256*4294967296*1*16*{}*48*{}*48*{}*32*{}*32*{}", hex(16), hex(48), hex(48), hex(32), hex(32)), format!("$pdf$5*6*256*-1028*2*16*{}*48*{}*48*{}*32*{}*32*{}", hex(16), hex(48), hex(48), hex(32), hex(32)), format!("$pdf$5*6*256*-1028*1*16*{}*48*{}*48*{}*32*{}*32*{}*1", hex(16), hex(48), hex(48), hex(32), hex(32)), format!("$pdf$5*6*256*-1028*1*16*{}*48*{}*48*{}*32*{}", hex(16), hex(48), hex(48), hex(32)), format!("$pdf$5*6*256*-1028*1*129*{}*48*{}*48*{}*32*{}*32*{}", hex(129), hex(48), hex(48), hex(32), hex(32))]),
        ("keepass4", format!("$keepass$*4*2*ef636ddf*65536*19*2*{}*{}*{}*{}*1*64*{}", hex(32), hex(32), hex(253), hex(32), hex(32)), vec![format!("$keepass$*4*2*00000000*65536*19*2*{}*{}*{}*{}", hex(32), hex(32), hex(253), hex(32)), format!("$keepass$*4*0*ef636ddf*65536*19*2*{}*{}*{}*{}", hex(32), hex(32), hex(253), hex(32)), format!("$keepass$*4*2*ef636ddf*65536*19*2*{}*{}*{}*{}", hex(31), hex(32), hex(253), hex(32)), format!("$keepass$*4*2*ef636ddf*65536*19*2*{}*{}*{}*{}*1*64", hex(32), hex(32), hex(253), hex(32)), format!("$keepass$*4*2*ef636ddf*65536*19*2*{}*{}*{}*{}*1*32*{}", hex(32), hex(32), hex(253), hex(32), hex(32)), format!("$keepass$*4*2*ef636ddf*65536*19*2*{}*{}*{}", hex(32), hex(32), hex(253))]),
        ("odf", format!("$odf$*1*1*100000*32*{}*16*{}*16*{}*0*{}", hex(32), hex(16), hex(16), hex(1024)), vec![format!("$odf$*1*0*100000*32*{}*16*{}*16*{}*0*{}", hex(32), hex(16), hex(16), hex(1024)), format!("$odf$*2*2*100000*32*{}*16*{}*16*{}*0*{}", hex(32), hex(16), hex(16), hex(1024)), format!("$odf$*1*1*100000*24*{}*16*{}*16*{}*0*{}", hex(32), hex(16), hex(16), hex(1024)), format!("$odf$*1*1*100000*32*{}*16*{}*16*{}*0*{}", hex(20), hex(16), hex(16), hex(1024)), format!("$odf$*1*1*100000*32*{}*17*{}*16*{}*0*{}", hex(32), hex(17), hex(16), hex(1024)), format!("$odf$*1*1*100000*32*{}*16*{}*16*{}*0*{}", hex(32), hex(16), hex(16), hex(1025)), format!("$odf$*1*1*100000*32*{}*16*{}*16*{}*1025*{}", hex(32), hex(16), hex(16), hex(1024))]),
        ("sevenzip", format!("$7z$2$19$0$$16${}$725883103$32$30${}$20${}", hex(16), hex(32), hex(1)), vec![format!("$7z$2$0$0$$16${}$725883103$32$30${}$20${}", hex(16), hex(32), hex(1)), format!("$7z$2$25$0$$16${}$725883103$32$30${}$20${}", hex(16), hex(32), hex(1)), format!("$7z$2$19$1$$16${}$725883103$32$30${}$20${}", hex(16), hex(32), hex(1)), format!("$7z$2$19$17${}$16${}$725883103$32$30${}$20${}", hex(17), hex(16), hex(32), hex(1)), format!("$7z$2$19$0$$8${}$725883103$32$30${}$20${}", hex(16), hex(32), hex(1)), format!("$7z$2$19$0$$16${}$725883103$31$30${}$20${}", hex(16), hex(32), hex(1)), format!("$7z$2$19$0$$16${}$725883103$32$30${}$20${}", hex(16), hex(32), hex(5)), format!("$7z$2$19$0$$16${}$725883103$32$30${}", hex(16), hex(32)), format!("$7z$2$19$0$$16${}$4294967296$32$30${}$20${}", hex(16), hex(32), hex(1))]),
        ("sevenzip", format!("$7z$128$19$0$$16${}$725883103$16$12${}", hex(16), hex(16)), vec![format!("$7z$128$19$0$$16${}$725883103$16$12${}$1", hex(16), hex(16))]),
        ("winzip", format!("$zip2$*0*2*0*{}*0a0b*20*{}*{}*$/zip2$", hex(12), hex(32), hex(10)), vec![format!("$zip2$*1*2*0*{}*0a0b*20*{}*{}*$/zip2$", hex(12), hex(32), hex(10)), format!("$zip2$*0*4*0*{}*0a0b*20*{}*{}*$/zip2$", hex(12), hex(32), hex(10)), format!("$zip2$*0*2*0*{}*0a0b*20*{}*{}*$/zip2$", hex(8), hex(32), hex(10)), format!("$zip2$*0*2*0*{}*a0b1c*20*{}*{}*$/zip2$", hex(12), hex(32), hex(10)), format!("$zip2$*0*2*0*{}*a0b*21*{}*{}*$/zip2$", hex(12), hex(32), hex(10)), format!("$zip2$*0*2*0*{}*0a0b*20*{}*{}*$/zip2$", hex(12), hex(32), hex(9)), format!("$zip2$*0*2*0*{}*0a0b*20*{}*{}", hex(12), hex(32), hex(10))]),
        ("securezip", format!("$zip3$*0*1*256*0*{}*{}*0*0*0*file * name.txt", hex(12), hex(144)), vec![format!("$zip3$*0*1*255*0*{}*{}*0*0*0*file * name.txt", hex(12), hex(144)), format!("$zip3$*0*1*256*0*{}*{}*0*0*0*file * name.txt", hex(17), hex(144)), format!("$zip3$*0*1*256*0*{}*{}*0*0*0*file * name.txt", hex(12), hex(256)), format!("$zip3$*0*1*256*0*{}*{}*0*1*0*file * name.txt", hex(12), hex(144)), format!("$zip3$*0*1*256*0*{}*{}*0*0*0", hex(12), hex(144))]),
        ("sshng", format!("$sshng$6$16${}$128${}$16$112", hex(16), hex(128)), vec![format!("$sshng$7$16${}$128${}$16$112", hex(16), hex(128)), format!("$sshng$6$16${}$128${}$16$112", hex(15), hex(128)), format!("$sshng$6$7${}$128${}", hex(7), hex(128)), format!("$sshng$6$16${}$127${}$16$100", hex(16), hex(128)), format!("$sshng$6$16${}$128${}$0$100", hex(16), hex(128)), format!("$sshng$6$16${}$128${}$16$113", hex(16), hex(128)), format!("$sshng$6$16${}$128${}", hex(16), hex(128)), format!("$sshng$2$16${}$128${}", hex(16), hex(128)), format!("$sshng$1$16${}$128${}$16$100", hex(16), hex(128)), format!("$sshng$6$16${}$128${}$16", hex(16), hex(128))]),
        ("sshng", format!("$sshng$0$8${}$128${}", hex(8), hex(128)), vec![]),
        ("snmpv3", format!("$SNMPv3$1$3${}${}${}", hex(100), hex(17), hex(12)), vec![format!("$SNMPv3$7$3${}${}${}", hex(100), hex(17), hex(12)), format!("$SNMPv3$1$x${}${}${}", hex(100), hex(17), hex(12)), format!("$SNMPv3$1$3${}${}${}", hex(1501), hex(17), hex(12)), format!("$SNMPv3$1$3${}${}${}", hex(100), hex(4), hex(12)), format!("$SNMPv3$1$3${}${}${}", hex(100), hex(33), hex(12)), format!("$SNMPv3$3$3${}${}${}", hex(100), hex(17), hex(12))]),
        ("solarwinds", "$solarwinds$0$admin$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".to_owned(), vec!["$solarwinds$2$admin$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".to_owned(), "$solarwinds$0$admin$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(), "$solarwinds$1$admin$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".to_owned(), "$solarwinds$0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".to_owned()]),
        ("known-hosts", "$known_hosts$|1|yivSFSAv9mhGu/GPc14KpaPMSjE=|I9L3FH6RGefWIFb0Po74BVN3Fto=".to_owned(), vec!["$known_hosts$|2|yivSFSAv9mhGu/GPc14KpaPMSjE=|I9L3FH6RGefWIFb0Po74BVN3Fto=".to_owned(), "$known_hosts$|1|yivSFSAv9mhGu/GPc14K|I9L3FH6RGefWIFb0Po74BVN3Fto=".to_owned(), "$known_hosts$|1|yivSFSAv9mhGu/GPc14KpaPMSjE=".to_owned()]),
        ("sip-digest", format!("$sip$*10.0.0.1*10.0.0.2*user*realm*REGISTER*sip*example.org**0a0b****MD5*{}", hex(16)), vec![format!("$sip$*10.0.0.1*10.0.0.2*user*realm*REGISTER*sip*example.org**0a0b****SHA*{}", hex(16)), format!("$sip$*10.0.0.1*10.0.0.2*user*realm*REGISTER*sip*example.org**0a0b****MD5*{}", hex(15)), "$sip$*10.0.0.1*10.0.0.2*user*realm*REGISTER*sip*example.org**0a0b****MD5".to_owned(), format!("$sip$*10.0.0.1*10.0.0.2*user*realm*REGISTER*sip*example.org**0a0b****MD5*{}*x", hex(16))]),
    ];
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    for (slug, valid, invalid) in cases {
        let descriptor = registry::by_slug(slug).expect("registered");
        let opts = ParseOptions::default();
        let value = registry::parse(descriptor, &valid, &opts)
            .unwrap_or_else(|error| panic!("`{slug}` rejected `{valid}`: {error}"));
        assert_eq!(value.render(&john).unwrap(), valid, "{slug}");
        for input in invalid {
            assert!(
                registry::parse(descriptor, &input, &opts).is_err(),
                "`{slug}` accepted `{input}`"
            );
        }
    }
}

#[test]
fn hashcat_only_formats_check_their_fields() {
    let hex = |bytes: usize| "0a".repeat(bytes);
    let mega = |kind: u8, key: usize| {
        let mut data = vec![2, kind];
        data.resize(2 + 6 + 32 + key + 32, 7);
        format!(
            "P!{}",
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, data)
        )
    };
    let fscrypt = |costs: &str, salt: usize| {
        format!(
            "$fscrypt${costs}*{}*{}*{}*{}",
            hex(salt),
            hex(16),
            hex(32),
            hex(32)
        )
    };
    let cases = [
        (
            "mega",
            mega(0, 16),
            vec![mega(0, 32), mega(1, 16), mega(2, 16)],
        ),
        (
            "mega",
            mega(1, 32),
            vec!["P!".to_owned(), "P!a*".to_owned()],
        ),
        (
            "fscrypt",
            fscrypt("3*16384*4", 16),
            vec![
                fscrypt("0*16384*4", 16),
                fscrypt("3*0*4", 16),
                fscrypt("3*16384*256", 16),
                fscrypt("3*16384*4", 15),
            ],
        ),
        (
            "cisco-ios4",
            "2btjjy78REtmYkkW0csHUbJZOstRXoWdX1mGrmmfeHI".to_owned(),
            vec![
                "2btjjy78REtmYkkW0csHUbJZOstRXoWdX1mGrmmfeH".to_owned(),
                "2btjjy78REtmYkkW0csHUbJZOstRXoWdX1mGrmmfeH+".to_owned(),
            ],
        ),
        (
            "yescrypt",
            "$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD".to_owned(),
            vec![
                "$y$$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD".to_owned(),
                "$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vx".to_owned(),
                "$gy$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD".to_owned(),
            ],
        ),
        (
            "bip39",
            "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:m/49'/0h/{0-9}/{1,2,3}'/0".to_owned(),
            vec![
                "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozu:m/49'".to_owned(),
                "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:49'".to_owned(),
                "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:m/".to_owned(),
                "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:m/{5-1}".to_owned(),
                "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:m/{0-4096}".to_owned(),
                "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:m/{1,x}".to_owned(),
                "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:mm".to_owned(),
                format!(
                    "abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:m{}",
                    "/0".repeat(17)
                ),
            ],
        ),
        (
            "mozilla-aes",
            format!(
                "$mozilla$*AES*{}*{}*10000*{}*{}",
                hex(48),
                hex(32),
                hex(16),
                hex(16)
            ),
            vec![
                format!(
                    "$mozilla$*DES*{}*{}*10000*{}*{}",
                    hex(48),
                    hex(32),
                    hex(16),
                    hex(16)
                ),
                format!(
                    "$mozilla$*AES*{}*{}*10000*{}*{}",
                    hex(32),
                    hex(32),
                    hex(16),
                    hex(16)
                ),
                format!(
                    "$mozilla$*AES*{}*{}*0*{}*{}",
                    hex(20),
                    hex(32),
                    hex(16),
                    hex(16)
                ),
                format!(
                    "$mozilla$*AES*{}*{}*10000*{}*{}",
                    hex(20),
                    hex(32),
                    hex(14),
                    hex(16)
                ),
            ],
        ),
        (
            "jwt",
            format!("eyJhbGciOiJIUzI1NiJ9.e30.{}", "A".repeat(43)),
            vec![
                format!("eyJhbGciOiJIUzI1NiJ9.e30.{}", "A".repeat(44)),
                format!("eyJhbGci*.e30.{}", "A".repeat(43)),
                format!(".e30.{}", "A".repeat(43)),
                "eyJhbGciOiJIUzI1NiJ9.e30".to_owned(),
            ],
        ),
        (
            "flask-session",
            format!("e30.YjdgRQ.{}", "A".repeat(27)),
            vec![
                format!("e30.YjdgRQ.{}", "A".repeat(26)),
                format!("e30..{}", "A".repeat(27)),
                format!("{}.YjdgRQ.{}", "A".repeat(121), "A".repeat(27)),
            ],
        ),
        (
            "mojolicious",
            format!("mojolicious=e30=---{}", hex(32)),
            vec![
                format!("mojolicious=---{}", hex(32)),
                format!("mojolicious=e30=---{}", hex(31)),
                format!("mojolicious=e3*=---{}", hex(32)),
                format!("mojolicious=e30=--{}", hex(32)),
            ],
        ),
        (
            "veeam",
            format!("$vbk$*{}*10000*{}", hex(64), hex(16)),
            vec![
                format!("$vbk$*{}*10000*{}", hex(63), hex(16)),
                format!("$vbk$*{}*0*{}", hex(64), hex(16)),
            ],
        ),
        (
            "securecrt",
            format!("S:\"Config Passphrase\"=02:{}", hex(64)),
            vec![
                format!("S:\"Config Passphrase\"=03:{}", hex(64)),
                format!("S:\"Config Passphrase\"=02:{}", hex(32)),
                format!("S:\"Config Passphrase\"=02:{}", hex(63)),
            ],
        ),
        (
            "iclass",
            format!(
                "$iclass${}${}${}${}${}",
                hex(8),
                hex(12),
                hex(4),
                hex(12),
                hex(4)
            ),
            vec![
                format!("$iclass${}${}${}${}", hex(8), hex(12), hex(4), hex(12)),
                format!("$iclass${}${}", hex(8), hex(12)),
                format!(
                    "$iclass${}${}${}${}${}",
                    hex(7),
                    hex(12),
                    hex(4),
                    hex(12),
                    hex(4)
                ),
                format!(
                    "$iclass2${}${}${}${}${}",
                    hex(8),
                    hex(12),
                    hex(4),
                    hex(12),
                    hex(4)
                ),
            ],
        ),
        (
            "iclass",
            format!("$iclass${}${}${}", hex(8), hex(12), hex(4)),
            vec![format!("$iclass${}${}${}$", hex(8), hex(12), hex(4))],
        ),
        (
            "onepassword-mobile",
            format!(
                "$mobilekeychain$a@example.org${}${}$1000${}${}${}",
                hex(32),
                hex(32),
                hex(12),
                hex(40),
                hex(16)
            ),
            vec![
                format!(
                    "$mobilekeychain$a@example.org${}${}$1000${}${}${}",
                    hex(32),
                    hex(32),
                    hex(8),
                    hex(40),
                    hex(16)
                ),
                format!(
                    "$mobilekeychain$a@example.org${}${}$0${}${}${}",
                    hex(32),
                    hex(32),
                    hex(12),
                    hex(40),
                    hex(16)
                ),
            ],
        ),
        (
            "rc4-dropn",
            "$rc4$40$0$e9a41693b759cf88929ca31203694f$0$48656c6c6f".to_owned(),
            vec![
                "$rc4$48$0$e9a41693b759cf88929ca31203694f$0$48656c6c6f".to_owned(),
                "$rc4$40$1000$e9a41693b759cf88929ca31203694f$0$48656c6c6f".to_owned(),
                "$rc4$40$0$$0$48656c6c6f".to_owned(),
                format!("$rc4$40$0$e9a4$0${}", hex(9)),
                "$rc4$40$0$e9a41693b7$1$48656c6c6f".to_owned(),
            ],
        ),
        (
            "scryptcrypt",
            "$7$C6..../....nRiFmykMMn62$SxIhqyA0SkQFM1dimuhCTqWH4zlIFIvfF.1IzSL.Rb/".to_owned(),
            vec![
                "$7$.6..../....nRiFmykMMn62$SxIhqyA0SkQFM1dimuhCTqWH4zlIFIvfF.1IzSL.Rb/".to_owned(),
                "$7$C...../....nRiFmykMMn62$SxIhqyA0SkQFM1dimuhCTqWH4zlIFIvfF.1IzSL.Rb/".to_owned(),
                format!(
                    "$7$C6..../....{}$SxIhqyA0SkQFM1dimuhCTqWH4zlIFIvfF.1IzSL.Rb/",
                    "s".repeat(198)
                ),
                "$7$C6..../....nRiFmykMMn62$SxIhqyA0SkQFM1dimuhCTqWH4zlIFIvfF.1IzSL.Rb".to_owned(),
            ],
        ),
        (
            "terra",
            format!("{}{}{}=", hex(16), hex(16), "A".repeat(107)),
            vec![
                format!("{}{}{}", hex(16), hex(16), "A".repeat(104)),
                hex(20),
                format!("{}zz{}{}=", hex(16), hex(15), "A".repeat(107)),
            ],
        ),
        (
            "teamspeak3",
            format!("$teamspeak$3${}=${}", "A".repeat(27), "A".repeat(152)),
            vec![
                format!("$teamspeak$2${}=${}", "A".repeat(27), "A".repeat(152)),
                format!("$teamspeak$3${}=${}", "A".repeat(27), "A".repeat(148)),
            ],
        ),
        (
            "mysql-a",
            format!(
                "$mysql$A$005*{}*{}",
                hex(20).to_uppercase(),
                "41".repeat(43)
            ),
            vec![
                format!("$mysql$A$05*{}*{}", hex(20), "41".repeat(43)),
                format!("$mysql$A$000*{}*{}", hex(20), "41".repeat(43)),
                format!("$mysql$A$005*{}*{}", hex(19), "41".repeat(43)),
                format!("$mysql$A$005*{}*{}", hex(20), "2a".repeat(43)),
            ],
        ),
        (
            "cisco-ios14",
            format!("$14$ZeF0$Yh3cTZvrtSWBcT${}", "a".repeat(43)),
            vec![
                format!("$14$ZeF0ZeF$Yh3cTZvrtSWBcT${}", "a".repeat(43)),
                format!("$14$ZeF0$Yh3cTZvrtSWBc${}", "a".repeat(43)),
                format!("$14$ZeF0$Yh3cTZvrtSWBcT${}", "a".repeat(42)),
            ],
        ),
        (
            "passlib-pbkdf2-sha1",
            "$pbkdf2$131000$r5WythYixPgfQ2jt3buXcg$8Kdr.QQEOaZIXNOrrru36I/.6Po".to_owned(),
            vec![
                "$pbkdf2$0$r5WythYixPgfQ2jt3buXcg$8Kdr.QQEOaZIXNOrrru36I/.6Po".to_owned(),
                "$pbkdf2$131000$r5WythYixPgfQ2jt3buXcg$8Kdr.QQEOaZIXNOrrru36I/.".to_owned(),
                "$pbkdf2$131000$*$8Kdr.QQEOaZIXNOrrru36I/.6Po".to_owned(),
            ],
        ),
        (
            "sspr-pbkdf2-sha1",
            format!("$pbkdf2-hmac-sha1$100000${}${}", hex(32), hex(20)),
            vec![
                format!("$pbkdf2-hmac-sha1$100000${}${}", hex(31), hex(20)),
                format!("$pbkdf2-hmac-sha1$0${}${}", hex(32), hex(20)),
            ],
        ),
        (
            "netwitness-sha256",
            format!("{}:MDAwMzY1NzYwODI4MQ==", hex(32).to_uppercase()),
            vec![
                format!("{}:MDAwMzY1*", hex(32)),
                format!("{}:", hex(32)),
                format!("{}:MDAw", hex(31)),
            ],
        ),
        (
            "totp",
            "000123:3600:613004:1234567890:322664:9876543210".to_owned(),
            vec![
                "597056".to_owned(),
                "59705:3600".to_owned(),
                "597056:3600:613004:3629".to_owned(),
                "597056:x".to_owned(),
                "111111:30:111111:60:111111:90:111111:120:111111:150".to_owned(),
            ],
        ),
    ];
    for (slug, valid, invalid) in cases {
        let descriptor = registry::by_slug(slug).expect("registered");
        let opts = ParseOptions::default();
        let value = registry::parse(descriptor, &valid, &opts)
            .unwrap_or_else(|error| panic!("`{slug}` rejected `{valid}`: {error}"));
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), valid);
        for input in invalid {
            assert!(
                registry::parse(descriptor, &input, &opts).is_err(),
                "`{slug}` accepted `{input}`"
            );
        }
    }
}

#[test]
fn bitcoin_address_kind_selects_the_modes() {
    let modes = |address: &str| {
        omniex::types::BitcoinWif::parse(address, &ParseOptions::default())
            .unwrap()
            .modes()
    };
    assert_eq!(
        modes("1Jv6EonXm9x4Dw4QjEPAhGfmzFxTL7b3Zj"),
        [28501, 28502, 30901, 30902].map(Mode::Hashcat)
    );
    assert_eq!(
        modes("bc1qxd76a5zamfyw0g2d2rxkdh0zt9m0uzmxmwjf0q"),
        [28503, 28504, 30903, 30904].map(Mode::Hashcat)
    );
    assert_eq!(
        modes("3H1YvmSdrjEfj9LvtiKJ8XiYq5htJRuejA"),
        [28505, 28506, 30905, 30906].map(Mode::Hashcat)
    );
}

#[test]
fn vmware_data_converts_to_hashcat_but_not_back() {
    let opts = ParseOptions::default();
    let vector = vector_for(registry::by_slug("vmware-vmx").unwrap()).unwrap();
    let value = omniex::types::VmwareVmx::parse(&vector.john[0].text(), &opts).unwrap();
    assert_eq!(value.modes().len(), 2);
    let line = value.render(&RenderOptions::default()).unwrap();
    let value = omniex::types::VmwareVmx::parse(&line, &opts).unwrap();
    assert_eq!(value.modes(), [Mode::Hashcat(27400)]);
}

#[test]
fn ospf_md5_packets_over_256_bytes_are_for_john_only() {
    let line = |packet: usize| format!("$netmd5${}${}", "0a".repeat(packet), "0a".repeat(16));
    let modes = |packet| {
        omniex::types::OspfMd5::parse(&line(packet), &ParseOptions::default())
            .unwrap()
            .modes()
    };
    assert_eq!(modes(256), [Mode::Hashcat(40001), Mode::John("net-md5")]);
    assert_eq!(modes(257), [Mode::John("net-md5")]);
}

#[test]
fn ospf_md5_tag_is_optional() {
    let slugs = |line: &str| {
        registry::identify(line, &ParseOptions::default())
            .iter()
            .map(|found| found.descriptor.slug)
            .collect::<Vec<_>>()
    };
    let digest = "1e372a8a233c6556253a0909bc3dcce6";
    let rip = "02020000ffff0003002c01145267d48d000000000000000000020000ac100100ffffff000000000000000001ffff0001";
    let ospf =
        "0201002cac1001010000000000000002000001105267ff8fffffff00000a0201000000280000000000000000";
    for packet in [rip, ospf] {
        let line = format!("{packet}${digest}");
        assert_eq!(slugs(&line), ["ospf-md5"]);
        let value = omniex::types::OspfMd5::parse(&line, &ParseOptions::default()).unwrap();
        let tagged = format!("$netmd5${line}");
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), tagged);
        assert_eq!(
            omniex::types::OspfMd5::parse(&tagged, &ParseOptions::default()).unwrap(),
            value
        );
    }
    for line in [
        format!("abcd${digest}"),
        format!("{}${digest}", ospf.replace("0002000001", "0001000001")),
        format!("{rip}${}", &digest[2..]),
        format!("{rip}{}${digest}", "00".repeat(1500)),
        format!("{rip}${digest}$"),
    ] {
        assert!(omniex::types::OspfMd5::parse(&line, &ParseOptions::default()).is_err());
    }
}

#[test]
fn johns_digest_tags_name_the_type() {
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let hex = |bytes: usize| "0a".repeat(bytes);
    for (tag, bytes, slug) in [
        ("$MD4$", 16, "md4"),
        ("$NT$", 16, "ntlm"),
        ("$dynamic_0$", 16, "md5"),
        ("$dynamic_29$", 16, "md5"),
        ("$dynamic_26$", 20, "sha1"),
        ("$SHA224$", 28, "sha224"),
        ("$SHA256$", 32, "sha256"),
        ("$SHA384$", 48, "sha384"),
        ("$SHA512$", 64, "sha512"),
        ("$raw-sm3$", 32, "sm3"),
        ("$panama$", 32, "panama"),
        ("$whirlpool$", 64, "whirlpool"),
        ("$ripemd$", 16, "ripemd"),
        ("$ripemd$", 20, "ripemd"),
        ("$haval$", 16, "haval"),
        ("$haval$", 32, "haval"),
        ("$tiger$", 24, "tiger"),
        ("$keccak256$", 32, "keccak"),
        ("$keccak$", 64, "keccak"),
        ("$stribog256$", 32, "streebog"),
        ("$stribog512$", 64, "streebog"),
        ("$gost$", 32, "gost"),
        ("$gost-cp$", 32, "gost"),
        ("$LION$", 68, "macos-sha512"),
    ] {
        let found = registry::identify(&format!("{tag}{}", hex(bytes)), &ParseOptions::default());
        assert_eq!(found.len(), 1, "{tag}");
        assert_eq!(found[0].descriptor.slug, slug, "{tag}");
        let rendered = found[0].value.render(&RenderOptions::default()).unwrap();
        assert_eq!(rendered, hex(bytes), "{tag}");
        if slug != "gost" {
            assert_eq!(found[0].value.render(&john).unwrap(), hex(bytes), "{tag}");
        }
        for wrong in [hex(bytes - 1), hex(bytes + 8), format!("{}x", hex(bytes))] {
            let descriptor = registry::by_slug(slug).unwrap();
            let line = format!("{tag}{wrong}");
            assert!(
                registry::parse(descriptor, &line, &ParseOptions::default()).is_err(),
                "{line}"
            );
        }
    }
    for (line, slug) in [
        ("{MD4}2zRtaR16zE3CYl2xn54/Ug==", "md4"),
        ("{MD5}CY9rzUYh03PK3k6DJie09g==", "md5"),
    ] {
        let found = registry::identify(line, &ParseOptions::default());
        assert_eq!(found.len(), 1, "{line}");
        assert_eq!(found[0].descriptor.slug, slug);
    }
}

#[test]
fn gost_tag_selects_the_sbox() {
    use omniex::types::{Gost, GostSbox};
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let digest = "0a".repeat(32);
    for (tag, sbox, hashcat) in [
        ("", None, &[6900, 40088][..]),
        ("$gost$", Some(GostSbox::Test), &[6900]),
        ("$gost-cp$", Some(GostSbox::CryptoPro), &[40088]),
    ] {
        let line = format!("{tag}{digest}");
        let value = Gost::parse(&line, &ParseOptions::default()).unwrap();
        assert_eq!(value.sbox, sbox);
        let mut modes = value.modes();
        assert_eq!(modes.pop(), Some(Mode::John("gost")));
        assert_eq!(
            modes,
            hashcat
                .iter()
                .copied()
                .map(Mode::Hashcat)
                .collect::<Vec<_>>()
        );
        assert_eq!(value.render(&john).unwrap(), line);
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), digest);
    }
}

/// Reads each line, checks that no type but `slug` takes it, and compares the
/// lines written for hashcat and John with the expected ones.
fn assert_converts(cases: &[(&str, &str, Option<&str>, Option<&str>)]) {
    let render = |value: &dyn omniex::HashValue, tool| {
        value
            .render(&RenderOptions {
                tool,
                ..RenderOptions::default()
            })
            .ok()
    };
    for (slug, line, hashcat, john) in cases {
        let found = registry::identify(line, &ParseOptions::default());
        let slugs = found
            .iter()
            .map(|found| found.descriptor.slug)
            .collect::<Vec<_>>();
        assert_eq!(slugs, [*slug], "{line}");
        let value = found[0].value.as_ref();
        assert_eq!(render(value, Tool::Hashcat).as_deref(), *hashcat, "{line}");
        assert_eq!(render(value, Tool::John).as_deref(), *john, "{line}");
    }
}

#[test]
fn johns_line_forms_convert() {
    assert_converts(&[
        (
            "as400-ssha1",
            "$dynamic_1590$CDF4063E283B51EDB7B9A8E6E542042000BD9AE9$HEX$0051005300450043004F00460052002000200020",
            Some("$as400$ssha1$*QSECOFR*CDF4063E283B51EDB7B9A8E6E542042000BD9AE9"),
            Some("$as400ssha1$CDF4063E283B51EDB7B9A8E6E542042000BD9AE9$QSECOFR"),
        ),
        (
            "cisco-asa",
            "$dynamic_20$h3mJrcH0901pqX/m$alex",
            Some("h3mJrcH0901pqX/m:alex"),
            Some("$dynamic_20$h3mJrcH0901pqX/m$alex"),
        ),
        (
            "crc32c",
            "$crc32c$00000000.98a61e94",
            Some("98a61e94:00000000"),
            Some("$crc32c$00000000.98a61e94"),
        ),
        (
            "sha256crypt",
            "$5$kc7lRD1fpYg0g.IP.ThisShouldBeTruncated.$d7CMTcEqJyTXyeq8hTdu/jB/I6DGkoo62NXbHIR7S43",
            Some("$5$kc7lRD1fpYg0g.IP$d7CMTcEqJyTXyeq8hTdu/jB/I6DGkoo62NXbHIR7S43"),
            Some("$5$kc7lRD1fpYg0g.IP$d7CMTcEqJyTXyeq8hTdu/jB/I6DGkoo62NXbHIR7S43"),
        ),
        (
            "ecryptfs",
            "$ecryptfs$0$92dc3db8feaf1676",
            Some("$ecryptfs$0$1$0011223344556677$92dc3db8feaf1676"),
            Some("$ecryptfs$0$1$0011223344556677$92dc3db8feaf1676"),
        ),
        (
            "formspring",
            "$dynamic_61$2a4fa0bf8c6a01dd625d3141746451ba51e07f99dc9143f1e25a37f65cb02eb4$RA",
            None,
            Some("2a4fa0bf8c6a01dd625d3141746451ba51e07f99dc9143f1e25a37f65cb02eb4$RA"),
        ),
        (
            "mediawiki-b",
            "$dynamic_9$de2874e33da25313d808d2a8cbf31485$113-",
            Some("$B$113$de2874e33da25313d808d2a8cbf31485"),
            Some("$B$113$de2874e33da25313d808d2a8cbf31485"),
        ),
        (
            "mschapv2",
            "$MSCHAPv2$4c092fd3fd98236502e8591100046326$b912ce522524d33123a982cf330a57f8e953fa7974042b5d$6a4915d0ce61d42be533640a75391925$1111",
            None,
            Some(
                "1111:::4c092fd3fd98236502e8591100046326:b912ce522524d33123a982cf330a57f8e953fa7974042b5d:6a4915d0ce61d42be533640a75391925",
            ),
        ),
        (
            "mschapv2",
            "$MSCHAPv2$8710da60ebfc4cab$c4e3bb55904c966927ee68e5f1472e1f5d8ec165713b5360$$",
            None,
            Some("$MSCHAPv2$8710da60ebfc4cab$c4e3bb55904c966927ee68e5f1472e1f5d8ec165713b5360$$"),
        ),
        (
            "netntlmv1",
            "$NETNTLM$1122334455667788$BFCCAF26128EC95F9999C9792F49434267A1D9B0EF89BFFB",
            Some("::::bfccaf26128ec95f9999c9792f49434267a1d9b0ef89bffb:1122334455667788"),
            Some("::::bfccaf26128ec95f9999c9792f49434267a1d9b0ef89bffb:1122334455667788"),
        ),
        (
            "netntlmv1",
            "$NETNTLM$c75c20bff9baa71f4765f360625700b0$81f5ecd8a77fe819f7f6689a08a27ac705fc2e1bb00cecb2",
            Some(
                ":::4765f360625700b000000000000000000000000000000000:81f5ecd8a77fe819f7f6689a08a27ac705fc2e1bb00cecb2:c75c20bff9baa71f",
            ),
            Some(
                ":::4765f360625700b000000000000000000000000000000000:81f5ecd8a77fe819f7f6689a08a27ac705fc2e1bb00cecb2:c75c20bff9baa71f",
            ),
        ),
        (
            "netntlmv1",
            "$NETLM$1122334455667788$16A7FDFE0CA109B937BFFB041F0E5B2D8B94A97D3FCA1A18",
            None,
            Some(":::16a7fdfe0ca109b937bffb041f0e5b2d8b94a97d3fca1a18::1122334455667788"),
        ),
        (
            "netntlmv1",
            "$NETHALFLM$1122334455667788$6E1EC36D3417CE9E09A4424309F116C4C991948DAEB4ADAD",
            None,
            Some(":::6e1ec36d3417ce9e09a4424309f116c4c991948daeb4adad::1122334455667788"),
        ),
        (
            "osc",
            "$dynamic_4$05de5c963ee6234dc7d52f7589a1922b$HEX$2020",
            None,
            Some("$OSC$2020$05de5c963ee6234dc7d52f7589a1922b"),
        ),
        (
            "phps",
            "$dynamic_6$ad14afbbf0e16d4ad8c8985263a3d051$HEX$247824",
            Some("$PHPS$247824$ad14afbbf0e16d4ad8c8985263a3d051"),
            Some("$PHPS$247824$ad14afbbf0e16d4ad8c8985263a3d051"),
        ),
        (
            "phps",
            "$dynamic_6$ad14afbbf0e16d4ad8c8985263a3d051$$x$",
            Some("$PHPS$247824$ad14afbbf0e16d4ad8c8985263a3d051"),
            Some("$PHPS$247824$ad14afbbf0e16d4ad8c8985263a3d051"),
        ),
        (
            "cisco-pix",
            "$dynamic_19$2KFQnbNIdI.2KYOU",
            Some("2KFQnbNIdI.2KYOU"),
            Some("2KFQnbNIdI.2KYOU"),
        ),
        (
            "postgres-cram-md5",
            "$postgre$postgres*684697c8*bf2a64f35feba7bf1b633d60393c1356",
            Some("$postgres$postgres*684697c8*bf2a64f35feba7bf1b633d60393c1356"),
            Some("$postgres$postgres*684697c8*bf2a64f35feba7bf1b633d60393c1356"),
        ),
        (
            "sap-bcode",
            "DOLLAR$$$---$C3413C498C48EB67",
            None,
            Some("DOLLAR$$$---$C3413C498C48EB67"),
        ),
        (
            "sap-passcode",
            "DOLLAR$$$---$E0180FD4542D8B6715E7D0D9EDE7E2D2E40C3D4D",
            None,
            Some("DOLLAR$$$---$E0180FD4542D8B6715E7D0D9EDE7E2D2E40C3D4D"),
        ),
        (
            "md5crypt",
            "$1$$qRPK7m23GJusamGpoGLby/",
            Some("$1$$qRPK7m23GJusamGpoGLby/"),
            Some("$1$$qRPK7m23GJusamGpoGLby/"),
        ),
        (
            "bcrypt",
            "$2x$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e",
            Some("$2x$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e"),
            Some("$2x$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e"),
        ),
        (
            "sunmd5",
            "$md5$rounds=904$Vc3VgyFx44iS8.Yu$Scf90iLWN6O6mT9TA06NK/",
            Some("$md5$rounds=904$Vc3VgyFx44iS8.Yu$Scf90iLWN6O6mT9TA06NK/"),
            Some("$md5$rounds=904$Vc3VgyFx44iS8.Yu$Scf90iLWN6O6mT9TA06NK/"),
        ),
        (
            "cisco-ios4",
            "$cisco4$LcV6aBcc/53FoCJjXQMd7rBUDEpeevrK8V5jQVoJEhU",
            Some("LcV6aBcc/53FoCJjXQMd7rBUDEpeevrK8V5jQVoJEhU"),
            Some("$cisco4$LcV6aBcc/53FoCJjXQMd7rBUDEpeevrK8V5jQVoJEhU"),
        ),
    ]);
}

#[test]
fn john_dynamic_spellings_are_checked() {
    let digest = "0a".repeat(16);
    for (slug, line) in [
        ("osc", format!("$dynamic_4${digest}$abc")),
        ("osc", format!("$dynamic_4${digest}")),
        ("phps", format!("$dynamic_6${digest}$HEX$2")),
        ("phps", format!("$dynamic_6${digest}$")),
        ("mediawiki-b", format!("$dynamic_9${digest}$113")),
        ("mediawiki-b", format!("$dynamic_9${digest}$-")),
        ("cisco-pix", "$dynamic_19$2KFQnbNIdI.2KYO".to_owned()),
        (
            "cisco-asa",
            "$dynamic_20$h3mJrcH0901pqX/m$alexis".to_owned(),
        ),
        ("cisco-asa", "$dynamic_20$0123456789abcdef$alex".to_owned()),
        ("formspring", format!("$dynamic_61${digest}$RA")),
        (
            "as400-ssha1",
            format!("$dynamic_1590${}$HEX$0051", "0a".repeat(20)),
        ),
        (
            "as400-ssha1",
            format!("$dynamic_1590${}$QSECOFR   ", "0a".repeat(20)),
        ),
        ("md5", format!("$dynamic_1${digest}")),
        ("sha1", format!("$dynamic_0${digest}00000000")),
    ] {
        let descriptor = registry::by_slug(slug).expect("registered");
        assert!(
            registry::parse(descriptor, &line, &ParseOptions::default()).is_err(),
            "`{slug}` accepted `{line}`"
        );
    }
    let value =
        omniex::types::CiscoAsa::parse("h3mJrcH0901pqX/m:$a", &ParseOptions::default()).unwrap();
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let line = value.render(&john).unwrap();
    assert_eq!(line, "$dynamic_20$h3mJrcH0901pqX/m$HEX$2461");
    assert_eq!(
        omniex::types::CiscoAsa::parse(&line, &ParseOptions::default()).unwrap(),
        value
    );
}

#[test]
fn sunmd5_keeps_the_hashed_prefix() {
    use omniex::types::SunMd5;
    let digest = "Scf90iLWN6O6mT9TA06NK/";
    let both = vec![Mode::Hashcat(3300), Mode::John("SunMD5")];
    for (salt, modes) in [
        ("$md5$rounds=904$Vc3VgyFx44iS8.Yu", both.clone()),
        ("$md5$rounds=904$Vc3VgyFx44iS8.Yu$", both.clone()),
        ("$md5,rounds=904$salt", both.clone()),
        ("$md5,rounds=904$salt$", both.clone()),
        ("$md5$salt", both.clone()),
        ("$md5$", vec![Mode::John("SunMD5")]),
        ("$md5,rounds=1000000$salt$", vec![Mode::Hashcat(3300)]),
    ] {
        let line = format!("{salt}${digest}");
        let value = SunMd5::parse(&line, &ParseOptions::default()).unwrap();
        assert_eq!(value.modes(), modes, "{line}");
        assert_eq!(value.render_value(&RenderOptions::default()), line);
    }
    for salt in [
        "$md5,salt",
        "$md5,rounds=$salt",
        "$md5,rounds=0904$salt",
        "$md5,rounds=+904$salt",
        "$md5,rounds=10000000$salt",
        "$md5$Vc3VgyFx44iS8.Yu0",
        "$md5$sa:lt",
        "$md5$salt$$",
    ] {
        let line = format!("{salt}${digest}");
        assert!(
            SunMd5::parse(&line, &ParseOptions::default()).is_err(),
            "{line}"
        );
    }
}

#[test]
fn johns_challenge_response_lines_are_checked() {
    let (chal, nt, md) = ("1122334455667788", "0a".repeat(24), "0b".repeat(16));
    let user = "u".repeat(105);
    let ess = format!("{chal}{}", "00".repeat(16));
    for (slug, valid, invalid) in [
        (
            "netntlmv1",
            format!("$NETNTLM${chal}${nt}"),
            vec![
                format!("$NETNTLM${chal}11${nt}"),
                format!("$NETNTLM${chal}${nt}00"),
                format!("$NETNTLM${chal}${nt}$"),
                format!("$NETLM${chal}{chal}${nt}"),
                format!("$NETLM${chal}${ess}"),
                format!("$NETHALFLM${chal}${}", &nt[2..]),
            ],
        ),
        (
            "netntlmv2",
            format!("$NETNTLMv2${user}${chal}${md}${}", "0c".repeat(14)),
            vec![
                format!("$NETNTLMv2${user}x${chal}${md}${}", "0c".repeat(14)),
                format!("$NETNTLMv2$us:er${chal}${md}${}", "0c".repeat(14)),
                format!("$NETNTLMv2$user${chal}${md}${}", "0c".repeat(13)),
                format!("$NETNTLMv2$user${chal}${md}${}", "0c".repeat(513)),
                format!("$NETNTLMv2$user${md}${md}${}", "0c".repeat(14)),
            ],
        ),
        (
            "mschapv2",
            format!("$MSCHAPv2${chal}${nt}$user"),
            vec![
                format!("$MSCHAPv2${chal}${nt}"),
                format!("$MSCHAPv2${chal}00${nt}$$"),
                format!("$MSCHAPv2${md}${nt}$$"),
                format!("$MSCHAPv2${md}${nt}${md}"),
                format!("$MSCHAPv2${md}${nt}${md}${}", "u".repeat(257)),
            ],
        ),
    ] {
        let descriptor = registry::by_slug(slug).expect("registered");
        let parse = |line: &str| registry::parse(descriptor, line, &ParseOptions::default());
        assert!(parse(&valid).is_ok(), "{valid}");
        for line in invalid {
            assert!(parse(&line).is_err(), "{line}");
        }
    }
}

#[test]
fn netntlmv2_offers_john_only_what_it_loads() {
    let modes = |user: &str, blob: usize| {
        let line = format!(
            "{user}::DOM:1122334455667788:{}:{}",
            "0b".repeat(16),
            "0c".repeat(blob)
        );
        omniex::types::NetNtlmV2::parse(&line, &ParseOptions::default())
            .unwrap()
            .modes()
            .contains(&Mode::John("netntlmv2"))
    };
    assert!(modes("user", 14));
    assert!(!modes("user", 13));
    assert!(!modes("HOST$", 14));
}

#[test]
fn dcc2_follows_the_loaders() {
    use omniex::types::Dcc2;
    let digest = "0a".repeat(16);
    let parse = |line: String| Dcc2::parse(&line, &ParseOptions::default());
    let value = parse(format!("$DCC2$10240##january#{digest}")).unwrap();
    assert_eq!(value.username, "#january");
    assert_eq!(value.modes().len(), 3);
    let value = parse(format!("$DCC2$january#{digest}")).unwrap();
    assert_eq!(
        (value.iterations, value.username.as_str()),
        (10240, "january")
    );
    let value = parse(format!("$DCC2$65536#user#{digest}")).unwrap();
    assert_eq!(value.modes(), [Mode::Hashcat(2100), Mode::Hashcat(31600)]);
    let value = parse(format!("$DCC2$10240#{}#{digest}", "u".repeat(129))).unwrap();
    assert_eq!(value.modes(), [Mode::Hashcat(2100), Mode::Hashcat(31600)]);
    assert!(parse(format!("$DCC2$+1#user#{digest}")).is_err());
    assert!(parse(format!("$DCC2${digest}")).is_err());
}

#[test]
fn sap_user_names_with_a_dollar_are_not_other_tags() {
    let parse = |line: &str| omniex::types::SapBcode::parse(line, &ParseOptions::default());
    assert_eq!(
        parse("DOLLAR$$$---$C3413C498C48EB67").unwrap().user,
        "DOLLAR$$$---"
    );
    for line in [
        "$ecryptfs$0$C3413C498C48EB67",
        "$LM$C3413C498C48EB67",
        "dollar$$C3413C498C48EB67",
        "DOLLAR$$$----$C3413C498C48EB67",
    ] {
        assert!(parse(line).is_err(), "{line}");
    }
}

#[test]
fn pdf_version_and_key_length_select_the_modes() {
    let pdf = |version: u8, revision: u8, bits: u32, id: usize| {
        let hex = |bytes: usize| "0a".repeat(bytes);
        let line = format!(
            "$pdf${version}*{revision}*{bits}*-4*1*{id}*{}*32*{}*32*{}",
            hex(id),
            hex(32),
            hex(32)
        );
        let value = omniex::types::Pdf::parse(&line, &ParseOptions::default()).unwrap();
        let mut modes = value.modes();
        assert_eq!(modes.pop(), Some(Mode::John("PDF")));
        modes
    };
    assert_eq!(pdf(1, 2, 40, 16), [10400, 10410].map(Mode::Hashcat));
    assert_eq!(pdf(1, 2, 40, 36), []);
    assert_eq!(pdf(1, 3, 40, 16), [Mode::Hashcat(10510)]);
    assert_eq!(pdf(2, 3, 128, 16), [10500, 25400].map(Mode::Hashcat));
    assert_eq!(pdf(4, 4, 128, 16), [10500, 25400].map(Mode::Hashcat));
    assert_eq!(pdf(4, 4, 128, 0), [Mode::Hashcat(10500)]);
    assert_eq!(pdf(2, 3, 64, 16), []);
    assert_eq!(pdf(1, 3, 40, 32), [Mode::Hashcat(10510)]);
    assert_eq!(pdf(1, 3, 40, 0), []);
}

#[test]
fn odf_reads_staroffice_lines() {
    let hex = |bytes: usize| "0a".repeat(bytes);
    let head = format!("0*0*1024*16*{}*8*{}*16*{}", hex(20), hex(8), hex(16));
    let parse = |line: &str| omniex::types::Odf::parse(line, &ParseOptions::default());
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };

    let padded = parse(&format!("$sxc$*{head}*756*760*{}", hex(760))).unwrap();
    assert_eq!(padded.modes(), [Mode::John("ODF")]);
    let line = padded.render(&john).unwrap();
    assert_eq!(line, format!("$odf$*{head}*756*{}", hex(760)));
    assert_eq!(parse(&line).unwrap(), padded);

    let whole = parse(&format!("$sxc$*{head}*1024*1024*{}", hex(1024))).unwrap();
    assert_eq!(whole.modes(), [Mode::Hashcat(18600), Mode::John("ODF")]);
    assert_eq!(
        whole.render(&john).unwrap(),
        format!("$odf$*{head}*1024*{}", hex(1024))
    );
    assert_eq!(
        whole.render(&RenderOptions::default()).unwrap(),
        format!("$odf$*{head}*0*{}", hex(1024)),
        "hashcat reads only an original length of 0"
    );

    for line in [
        format!("$sxc$*{head}*756*{}", hex(760)),
        format!("$sxc$*{head}*756*756*{}", hex(760)),
        format!("$sxc$*{head}*756*x*{}", hex(760)),
        format!("$sxc$*{head}*1025*1024*{}", hex(1024)),
        format!("$sxc$*{head}*1024*1025*{}", hex(1025)),
        format!("$sxc$*{head}*756*760*{}*0", hex(760)),
        format!("$odf$*{head}*756*760*{}", hex(760)),
    ] {
        assert!(parse(&line).is_err(), "{line}");
    }
}

#[test]
fn pdf_reads_johns_older_form() {
    let hex = |byte: &str, count: usize| byte.repeat(count);
    let (owner, user, id) = (hex("0b", 32), hex("0c", 32), hex("0d", 16));
    let old = |owner: &str, user: &str, id: &str, rest: &str| {
        format!("$pdf$Standard*{owner}*{user}*16*{id}*{rest}")
    };
    let parse = |line: &str| omniex::types::Pdf::parse(line, &ParseOptions::default());
    for (rest, head, modes) in [
        ("1*1*0*1*6*40*-4*2*1", "1*2*40*-4*1", vec![10400, 10410]),
        (
            "0*1*0*1*4*128*-1028*3*2",
            "2*3*128*-1028*0",
            vec![10500, 25400],
        ),
        (
            "1*0*1*1*4*128*4294966268*3*2",
            "2*3*128*-1028*1",
            vec![10500, 25400],
        ),
    ] {
        let value = parse(&old(&owner, &user, &id, rest)).unwrap();
        let mut expected: Vec<Mode> = modes.into_iter().map(Mode::Hashcat).collect();
        expected.push(Mode::John("PDF"));
        assert_eq!(value.modes(), expected, "{rest}");
        for tool in [Tool::Hashcat, Tool::John] {
            let options = RenderOptions {
                tool,
                ..RenderOptions::default()
            };
            assert_eq!(
                value.render(&options).unwrap(),
                format!("$pdf${head}*16*{id}*32*{user}*32*{owner}")
            );
        }
    }

    let good = "1*1*0*1*4*128*-1028*3*2";
    let valid = old(&owner, &user, &id, good);
    for line in [
        old(&hex("0b", 31), &user, &id, good),
        old(&owner, &hex("0c", 33), &id, good),
        old(&owner, &user, &hex("0d", 15), good),
        old(&hex("0B", 32), &user, &id, good),
        old(&owner, &hex("0C", 32), &id, good),
        old(&owner, &user, &hex("0D", 16), good),
        old(&owner, &hex("0g", 32), &id, good),
        valid.replace("*16*", "*17*"),
        old(&owner, &user, &id, "2*1*0*1*4*128*-1028*3*2"),
        old(&owner, &user, &id, "1*2*0*1*4*128*-1028*3*2"),
        old(&owner, &user, &id, "1*1*2*1*4*128*-1028*3*2"),
        old(&owner, &user, &id, "1*1*0*1*4*260*-1028*3*2"),
        old(&owner, &user, &id, "1*1*0*1*4*36*-1028*3*2"),
        old(&owner, &user, &id, "1*1*0*1*4*42*-1028*3*2"),
        old(&owner, &user, &id, "1*1*0*1*4*128*4294967296*3*2"),
        old(&owner, &user, &id, "1*1*0*1*4*128*-1028*x*2"),
        old(&owner, &user, &id, "1*1*0*1*4*128*-1028*3*x"),
        old(&owner, &user, &id, "1*1*0*1*4*128*-1028*3"),
        format!("{valid}*0"),
    ] {
        assert!(parse(&line).is_err(), "{line}");
    }
}

#[test]
fn pdf_user_password_is_kept_for_the_owner_password_attack() {
    let hex = |bytes: usize| "0a".repeat(bytes);
    let line = |permissions: i32, password: &str| {
        format!(
            "$pdf$2*3*128*{permissions}*1*16*{}*32*{}*32*{}*{password}",
            hex(16),
            hex(32),
            hex(32)
        )
    };
    let opts = ParseOptions::default();
    for password in ["", "secret", "a*b:c", &"p".repeat(32)] {
        let line = line(-3904, password);
        let value = omniex::types::Pdf::parse(&line, &opts).unwrap();
        assert_eq!(value.user_password.as_deref(), Some(password));
        assert_eq!(value.modes(), [Mode::Hashcat(25400), Mode::John("PDF")]);
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), line);
    }
    let value = omniex::types::Pdf::parse(&line(-1_000_000, "secret"), &opts).unwrap();
    assert_eq!(value.modes(), [Mode::John("PDF")]);
    assert!(omniex::types::Pdf::parse(&line(-4, &"p".repeat(33)), &opts).is_err());
}

#[test]
fn keepass_contents_and_cipher_select_the_tools() {
    let modes = |version: u8, algorithm: u8, contents: usize| {
        let hex = |bytes: usize| "0a".repeat(bytes);
        let (seed, inline) = match version {
            1 => (16, format!("1*{contents}*")),
            _ => (32, String::new()),
        };
        let line = format!(
            "$keepass$*{version}*50000*{algorithm}*{}*{}*{}*{}*{inline}{}",
            hex(seed),
            hex(32),
            hex(16),
            hex(32),
            hex(contents)
        );
        omniex::types::Keepass::parse(&line, &ParseOptions::default())
            .unwrap()
            .modes()
    };
    let hashcat = [13400, 29700].map(Mode::Hashcat);
    let john = Mode::John("KeePass");
    assert_eq!(modes(1, 1, 0x7f_ff00), [hashcat[0], hashcat[1], john]);
    assert_eq!(modes(1, 1, 0x80_0010), [john]);
    assert_eq!(modes(1, 0, 48), [hashcat[0], hashcat[1], john]);
    // hashcat takes the end of this line for a key file.
    assert_eq!(modes(1, 0, 32), [john]);
    assert_eq!(modes(1, 2, 48), hashcat);
    assert_eq!(modes(2, 1, 32), []);
}

#[test]
fn bitcoin_wif_writes_bech32_addresses_in_lower_case() {
    let address = "bc1qxd76a5zamfyw0g2d2rxkdh0zt9m0uzmxmwjf0q";
    let upper = address.to_ascii_uppercase();
    let value = omniex::types::BitcoinWif::parse(&upper, &ParseOptions::default()).unwrap();
    assert_eq!(value.render(&RenderOptions::default()).unwrap(), address);
}

#[test]
fn rakp_digest_selects_the_format() {
    for (digest, label, hashcat) in [
        (16, "RAKP-MD5", Some(7350)),
        (20, "RAKP-SHA1", Some(7300)),
        (32, "RAKP-SHA256", None),
    ] {
        let line = format!("$rakp${}${}", "0a".repeat(60), "0a".repeat(digest));
        let value = omniex::types::Rakp::parse(&line, &ParseOptions::default()).unwrap();
        let modes: Vec<_> = hashcat
            .map(Mode::Hashcat)
            .into_iter()
            .chain([Mode::John(label)])
            .collect();
        assert_eq!(value.modes(), modes);
    }
}

#[test]
fn hmac_converts_when_the_password_is_the_key() {
    let john_opts = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let hex = |bytes: usize| "0a".repeat(bytes);
    let parse = |line: &str| {
        Hmac::parse(line, &ParseOptions::default())
            .unwrap_or_else(|error| panic!("{line}: {error}"))
    };

    let value = parse(&format!("Beppe#Grillo#{}", hex(20).to_uppercase()));
    assert_eq!(value.salt, "Beppe#Grillo");
    assert_eq!(
        value.modes(),
        [
            Mode::Hashcat(150),
            Mode::Hashcat(40013),
            Mode::John("HMAC-SHA1")
        ]
    );
    assert_eq!(
        value.render(&RenderOptions::default()).unwrap(),
        format!("{}:Beppe#Grillo", hex(20))
    );
    let value = parse(&format!("{}:a#b", hex(16)));
    assert_eq!(
        value.modes(),
        [Mode::Hashcat(50), Mode::Hashcat(60), Mode::John("HMAC-MD5")]
    );
    assert_eq!(
        value.render(&john_opts).unwrap(),
        format!("a#b#{}", hex(16))
    );
    let value = parse(&format!("{}: a", hex(16)));
    assert_eq!(value.modes(), [Mode::Hashcat(50), Mode::Hashcat(60)]);
    let value = parse(&format!("{}:", hex(16)));
    assert_eq!(value.render(&john_opts).unwrap(), format!("#{}", hex(16)));

    for (digest, label, max) in [
        (16, "HMAC-MD5", 183),
        (20, "HMAC-SHA1", 55),
        (28, "HMAC-SHA224", 759),
        (32, "HMAC-SHA256", 759),
        (48, "HMAC-SHA384", 239),
        (64, "HMAC-SHA512", 239),
    ] {
        let john = Mode::John(label);
        let line = |salt: usize| format!("{}#{}", "s".repeat(salt), hex(digest));
        assert!(parse(&line(max)).modes().contains(&john), "{label}");
        assert!(!parse(&line(max + 1)).modes().contains(&john), "{label}");
    }
    for line in [
        format!("a:b#{}", hex(16)),
        format!("a#{}", hex(40)),
        format!("a#{}", hex(15)),
        format!("{}:a", hex(28)),
        format!("{}:a", hex(48)),
    ] {
        assert!(
            Hmac::parse(&line, &ParseOptions::default()).is_err(),
            "accepted `{line}`"
        );
    }
}

#[test]
fn lastpass_converts_what_the_digest_encrypts() {
    let hashcat = Mode::Hashcat(6800);
    let zero_iv = "00".repeat(16);
    let john_opts = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let parse = |line: &str| {
        omniex::types::Lastpass::parse(line, &ParseOptions::default())
            .unwrap_or_else(|error| panic!("{line}: {error}"))
    };

    let digest = "6f5d8cec3615fc9ac7ba2e0569bce4f5";
    let value = parse(&format!("$lp$hackme@mailinator.com${digest}"));
    assert_eq!((value.iterations, value.iv), (500, None));
    assert_eq!(value.modes(), [hashcat, Mode::John("lp")]);
    assert_eq!(
        value.render(&RenderOptions::default()).unwrap(),
        format!("{digest}:500:hackme@mailinator.com:{zero_iv}")
    );
    let value = parse(&format!("$lp$lulu@mailinator.com$1234${digest}"));
    assert_eq!(value.iterations, 1234);
    assert_eq!(
        value.render(&RenderOptions::default()).unwrap(),
        format!("{digest}:1234:lulu@mailinator.com:{zero_iv}")
    );
    let value = parse(&format!("$lp$3${digest}"));
    assert_eq!(value.modes(), [Mode::John("lp")]);

    let login = "$lastpass$hackme@mailinator.com$500$i+hJCwPOj5eQN4tvHcMguoejx4VEmiqzOXOdWIsZKlk=";
    let value = parse(login);
    assert_eq!(value.modes(), [hashcat, Mode::John("LastPass")]);
    assert_eq!(value.render(&john_opts).unwrap(), login);
    assert_eq!(
        value.render(&RenderOptions::default()).unwrap(),
        format!("8be8490b03ce8f9790378b6f1dc320ba:500:hackme@mailinator.com:{zero_iv}")
    );
    let value = parse(&format!(
        "$lastpass${}$500$2W/GA8d2N+Z4HGvRYs2R7w==",
        "a".repeat(33)
    ));
    assert_eq!(value.modes(), [Mode::John("LastPass")]);

    let value = parse(&format!("{digest}:999999:a@example.org:{zero_iv}"));
    assert_eq!(value.plaintext, None);
    assert_eq!(value.modes(), [hashcat]);
    let value = parse(&format!("{digest}:1::{zero_iv}"));
    assert_eq!(value.modes(), []);
}

#[test]
fn lastpass_follows_the_loaders() {
    let digest = "0a".repeat(16);
    let name = "a".repeat(33);
    for line in [
        format!("$lp${name}${digest}"),
        format!("$lp$a@example.org$0${digest}"),
        format!("$lp$a@example.org$+5${digest}"),
        "$lp$a@example.org$5000".to_owned(),
        format!("$lp$a@example.org$5000${digest}0a"),
        format!("$lp$a@example.org$5000${digest}$"),
        format!("$lastpass${}$500$2W/GA8d2N+Z4HGvRYs2R7w==", "a".repeat(129)),
        "$lastpass$a@example.org$500$2W/GA8d2N+Z4HGvRYs2R".to_owned(),
        "$lastpass$a@example.org$-1$2W/GA8d2N+Z4HGvRYs2R7w==".to_owned(),
        format!("{digest}:1000000:a@example.org:{digest}"),
        format!("{digest}:0:a@example.org:{digest}"),
        format!("{digest}:500:{name}:{digest}"),
        format!("{digest}:500:a@example.org:{digest}0a"),
        format!("{digest}0a:500:a@example.org:{digest}"),
    ] {
        assert!(
            omniex::types::Lastpass::parse(&line, &ParseOptions::default()).is_err(),
            "accepted `{line}`"
        );
    }
}

#[test]
fn sspr_algorithm_selects_the_salt_and_digest_length() {
    let hex = |bytes: usize| "0a".repeat(bytes);
    let parse = |line: &str| omniex::types::Sspr::parse(line, &ParseOptions::default());
    let value = parse(&format!("$sspr$1$1000$NONE${}", hex(20))).unwrap();
    assert_eq!(value.algorithm, omniex::types::SsprAlgorithm::Sha1);
    assert_eq!(value.salt, None);
    let value = parse(&format!("$sspr$2$1000$NONE${}", hex(20))).unwrap();
    assert_eq!(value.salt.as_deref(), Some("NONE"));
    for line in [
        format!("$sspr$5$1000$salt${}", hex(64)),
        format!("$sspr$0$1000$salt${}", hex(16)),
        format!("$sspr$1$1000$NONE${}", hex(16)),
        format!("$sspr$3$1000$salt${}", hex(64)),
        format!("$sspr$4$1000$salt${}", hex(32)),
        format!("$sspr$3$0$salt${}", hex(32)),
        format!("$sspr$3$+1000$salt${}", hex(32)),
        format!("$sspr$3$1000$salt${}$", hex(32)),
        format!("$sspr$3$1000${}", hex(32)),
    ] {
        assert!(parse(&line).is_err(), "accepted `{line}`");
    }
}

#[test]
fn tool_limits_select_the_modes() {
    let hex = |bytes: usize| "0a".repeat(bytes);
    let scrypt = "SxIhqyA0SkQFM1dimuhCTqWH4zlIFIvfF.1IzSL.Rb/";
    let odf = |iterations: u32, data: usize| {
        format!(
            "$odf$*0*0*{iterations}*16*{}*8*{}*16*{}*0*{}",
            hex(20),
            hex(8),
            hex(16),
            hex(data)
        )
    };
    let cases = [
        (
            "openbsd-softraid",
            format!(
                "$openbsd-softraid$16${}${}${}$1",
                hex(128),
                hex(2048),
                hex(20)
            ),
            vec![Mode::Hashcat(38800), Mode::John("OpenBSD-SoftRAID")],
        ),
        (
            "kwallet",
            format!("$kwallet$88${}", hex(64)),
            vec![Mode::Hashcat(36410)],
        ),
        (
            "electrum",
            format!("$electrum$5*02{}*{}*{}", hex(32), hex(1000), hex(32)),
            vec![Mode::John("electrum"), Mode::John("electrum-modern-opencl")],
        ),
        (
            "encdatavault-md5",
            format!("$encdv$1$1${}${}", hex(8), hex(4)),
            vec![Mode::John("ENCDataVault-MD5")],
        ),
        (
            "encdatavault-md5",
            format!("$encdv$3$1${}${}${}", hex(8), hex(8), hex(128)),
            vec![Mode::Hashcat(29940), Mode::John("ENCDataVault-MD5")],
        ),
        (
            "scryptcrypt",
            format!("$7$2/..../....${scrypt}"),
            vec![Mode::John("scrypt")],
        ),
        (
            "scryptcrypt",
            format!("$7$C6..../....{}${scrypt}", "s".repeat(64)),
            vec![Mode::Hashcat(36300), Mode::John("scrypt")],
        ),
        (
            "scryptcrypt",
            format!("$7$C6..../....{}${scrypt}", "s".repeat(197)),
            vec![Mode::John("scrypt")],
        ),
        (
            "sm3crypt",
            format!("$sm3${}${}", "s".repeat(16), "a".repeat(43)),
            vec![Mode::Hashcat(35100), Mode::John("sm3crypt")],
        ),
        (
            "sm3crypt",
            format!("$sm3${}${}", "s".repeat(20), "a".repeat(43)),
            vec![Mode::Hashcat(35100)],
        ),
        (
            "odf",
            odf(1000, 8),
            vec![Mode::Hashcat(18600), Mode::John("ODF")],
        ),
        ("odf", odf(999, 8), vec![Mode::John("ODF")]),
        ("odf", odf(1000, 7), vec![Mode::John("ODF")]),
        (
            "blake2b",
            format!("$BLAKE2${}", hex(32)),
            vec![Mode::Hashcat(34800)],
        ),
        (
            "blake2b",
            format!("$BLAKE2${}", hex(64)),
            vec![Mode::Hashcat(600), Mode::John("Raw-Blake2")],
        ),
        (
            "salted-blake2b",
            format!("$BLAKE2${}:{}", hex(32), "s".repeat(256)),
            vec![Mode::Hashcat(34810), Mode::Hashcat(34820)],
        ),
        (
            "salted-blake2b",
            format!("$BLAKE2${}:{}", hex(64), "s".repeat(256)),
            vec![Mode::Hashcat(610), Mode::Hashcat(620)],
        ),
        ("edon-r", hex(32), vec![Mode::Hashcat(40166)]),
        ("edon-r", hex(64), vec![Mode::Hashcat(40167)]),
        (
            "sspr",
            format!("$sspr$2$100000${}${}", "s".repeat(32), hex(20)),
            vec![Mode::Hashcat(40059), Mode::John("sspr")],
        ),
        (
            "sspr",
            format!("$sspr$3$1000${}${}", "s".repeat(32), hex(32)),
            vec![Mode::John("sspr")],
        ),
        (
            "sspr",
            format!("$sspr$3$1000${}${}", "0".repeat(16), hex(32)),
            vec![Mode::Hashcat(40061), Mode::John("sspr")],
        ),
        (
            "sspr",
            format!("$sspr$3$100000${}${}", "s".repeat(32), hex(32)),
            vec![Mode::Hashcat(40060), Mode::John("sspr")],
        ),
        (
            "sspr",
            format!("$sspr$4$1000${}${}", "0".repeat(16), hex(64)),
            vec![Mode::Hashcat(40063), Mode::John("sspr")],
        ),
        (
            "sspr",
            format!("$sspr$2$1000${}${}", "0".repeat(16), hex(20)),
            vec![Mode::John("sspr")],
        ),
        (
            "sspr",
            format!("$sspr$2$2147483648${}${}", "s".repeat(32), hex(20)),
            vec![],
        ),
        (
            "sspr",
            format!("$sspr$0$1000$NONE${}", hex(16)),
            vec![Mode::John("sspr")],
        ),
        (
            "sspr",
            format!("$sspr$4$100000${}${}", "s".repeat(31), hex(64)),
            vec![Mode::John("sspr")],
        ),
        (
            "sspr-pbkdf2-sha1",
            format!("$pbkdf2-hmac-sha1$100001${}${}", hex(32), hex(20)),
            vec![],
        ),
        (
            "sspr-pbkdf2-sha512",
            format!("$pbkdf2-hmac-sha512$100000.{}.{}", hex(32), hex(64)),
            vec![Mode::Hashcat(40066)],
        ),
    ];
    for (slug, line, modes) in cases {
        let descriptor = registry::by_slug(slug).unwrap();
        let value = registry::parse(descriptor, &line, &ParseOptions::default())
            .unwrap_or_else(|error| panic!("`{slug}` rejected `{line}`: {error}"));
        assert_eq!(value.modes(), modes, "{slug}");
    }
}

#[test]
fn sevenzip_iv_sizes_are_adapted_to_john() {
    let iv = format!("{}{}", "0a".repeat(11), "00".repeat(5));
    let line = |size: u8| format!("$7z$0$19$0$${size}${iv}$1$16$12${}", "0a".repeat(16));
    let value = omniex::types::SevenZip::parse(&line(11), &ParseOptions::default()).unwrap();
    assert_eq!(value.render(&RenderOptions::default()).unwrap(), line(11));
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    assert_eq!(value.render(&john).unwrap(), line(16));
}

#[test]
fn sevenzip_compression_and_filter_select_the_tools() {
    let hashcat = Mode::Hashcat(11600);
    let john = Mode::John("7z");
    let line = |data_type: u8, tail: &str| {
        format!(
            "$7z${data_type}$19$0$$16${}$1$32$30${}{tail}",
            "0a".repeat(16),
            "0a".repeat(32)
        )
    };
    let parse = |line: &str| {
        omniex::types::SevenZip::parse(line, &ParseOptions::default())
            .unwrap_or_else(|error| panic!("{line}: {error}"))
    };
    for (data_type, tail, modes) in [
        (0, "", vec![hashcat, john]),
        (128, "", vec![john]),
        (1, "$20$5d00000100", vec![hashcat, john]),
        (3, "$20$5d00000100", vec![]),
        (6, "$20$", vec![john]),
        (7, "$20$", vec![hashcat, john]),
        (7, "$20", vec![john]),
        (8, "$20$0104030000", vec![hashcat]),
        (16, "$20$", vec![]),
        (18, "$20$18", vec![john]),
        (130, "$20$18", vec![]),
        (130, "$20$18$03", vec![john]),
        (135, "$20$03", vec![john]),
        (146, "$20$18", vec![]),
    ] {
        assert_eq!(
            parse(&line(data_type, tail)).modes(),
            modes,
            "{data_type}{tail}"
        );
    }

    let options = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    for tail in ["$20$$03", "$20$03"] {
        let value = parse(&line(135, tail));
        assert_eq!(value.filter_attributes, Some(vec![3]));
        assert_eq!(value.render(&options).unwrap(), line(135, "$20$03"));
    }
}

#[test]
fn sip_digest_follows_each_tools_field_limits() {
    let modes = |user: usize, method: usize, resource: usize, nonce: usize, qop: &str| {
        let line = format!(
            "$sip$***{}*realm*{}*sip*{}**{}***{qop}*MD5*{}",
            "u".repeat(user),
            "M".repeat(method),
            "x".repeat(resource),
            "n".repeat(nonce),
            "0a".repeat(16)
        );
        omniex::types::SipDigest::parse(&line, &ParseOptions::default())
            .unwrap()
            .modes()
    };
    let (hashcat, john) = (Mode::Hashcat(11400), Mode::John("SIP"));
    assert_eq!(modes(112, 16, 233, 128, "auth"), [hashcat, john]);
    assert_eq!(modes(113, 16, 11, 16, ""), [john]);
    assert_eq!(modes(129, 16, 11, 16, ""), []);
    assert_eq!(modes(4, 17, 11, 16, ""), [hashcat]);
    assert_eq!(modes(4, 16, 234, 16, ""), [john]);
    assert_eq!(modes(4, 16, 0, 16, ""), [john]);
    assert_eq!(modes(4, 16, 11, 989, ""), [hashcat]);
    assert_eq!(modes(4, 16, 11, 990, ""), []);
    assert_eq!(modes(4, 16, 11, 982, "auth"), [hashcat]);
    assert_eq!(modes(4, 16, 11, 983, "auth"), []);
}

#[test]
fn crypt_lines_keep_their_round_count() {
    for (slug, prefix, digest, john) in [
        ("md5crypt", "$1$", 22, false),
        ("apr1", "$apr1$", 22, false),
        ("sha256crypt", "$5$", 43, true),
        ("sha512crypt", "$6$", 86, true),
    ] {
        let line = format!("{prefix}rounds=6000$saltsalt${}", "a".repeat(digest));
        let descriptor = registry::by_slug(slug).unwrap();
        let value = registry::parse(descriptor, &line, &ParseOptions::default()).unwrap();
        assert_eq!(value.render(&RenderOptions::default()).unwrap(), line);
        let modes = value.modes();
        assert!(modes.iter().any(|mode| matches!(mode, Mode::Hashcat(_))));
        assert_eq!(
            modes.iter().any(|mode| matches!(mode, Mode::John(_))),
            john,
            "{slug}"
        );
    }
}

#[test]
fn hmac_salts_that_look_like_a_cached_logon_are_left_to_hashcat() {
    let hmac = registry::by_slug("hmac").unwrap();
    let options = ParseOptions::default();
    for salt in ["$DCC2$8e86a279d6e182b3c811c559e6b15484", "M$user", "M$"] {
        let line = format!("{}:{salt}", "86".repeat(16));
        let value = registry::parse(hmac, &line, &options).unwrap();
        assert_eq!(value.modes(), [Mode::Hashcat(50), Mode::Hashcat(60)]);
    }
    let line = format!("{}:m$user", "86".repeat(16));
    let value = registry::parse(hmac, &line, &options).unwrap();
    assert!(value.modes().contains(&Mode::John("HMAC-MD5")));
}

#[test]
fn pkzip_entries_are_fields() {
    use omniex::types::{Pkzip, PkzipContent};
    use omniex::{ModeCompat, Parse};

    let parse = |line: &str| Pkzip::parse(line, &ParseOptions::default());
    let line = "$pkzip2$2*1*1*0*8*3*a1b2*c3d4*010203*2*0*4*9*eb50cc6a*1f*28*0*4*eb50*2c21*0a0b0c0d*$/pkzip2$";
    let value = parse(line).unwrap();
    assert_eq!(value.checksum_size, 1);
    let [first, second] = &value.entries[..] else {
        panic!("two entries");
    };
    assert!(first.deflated && !second.deflated);
    assert_eq!(first.checksum, [0xa1, 0xb2]);
    assert_eq!(first.time_checksum, Some([0xc3, 0xd4]));
    assert!(matches!(&first.content, PkzipContent::Start(data) if data.as_ref() == [1, 2, 3]));
    let PkzipContent::Full { location, data } = &second.content else {
        panic!("the second entry has its data");
    };
    assert_eq!((location.uncompressed, location.crc), (9, 0xeb50_cc6a));
    assert_eq!((location.offset, location.header), (0x1f, 0x28));
    assert_eq!(data.as_ref(), [10, 11, 12, 13]);
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    assert_eq!(value.render(&john).unwrap(), line);

    // John reads an archive by its name, and hashcat takes the name for data.
    let archive = "$pkzip$1*2*3*0*4000*9000*eb50cc6a*0*28*8*5*eb50*a.zip*$/pkzip$";
    let value = parse(archive).unwrap();
    assert_eq!(value.modes(), [Mode::John("PKZIP")]);
    assert_eq!(value.render(&john).unwrap(), archive);
    assert!(parse(&archive.replace("*5*", "*6*")).is_err());

    // hashcat needs at least one checksum byte.
    let unchecked = "$pkzip$1*0*1*0*8*3*a1b2*010203*$/pkzip$";
    assert_eq!(parse(unchecked).unwrap().modes(), [Mode::John("PKZIP")]);
    for (from, to) in [
        ("$1*0*", "$0*0*"),
        ("$1*0*", "$9*0*"),
        ("$1*0*", "$1*3*"),
        ("*8*3*", "*9*3*"),
        ("*8*3*", "*8*4*"),
        ("*a1b2*", "*a1b*"),
        ("010203", "01020x"),
        ("*$/pkzip$", "*00*$/pkzip$"),
        ("*$/pkzip$", ""),
    ] {
        assert!(parse(&unchecked.replacen(from, to, 1)).is_err(), "{to}");
    }
}
