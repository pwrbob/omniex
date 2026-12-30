//! MS Office 2007+ encrypted document extraction.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use byteorder::{ByteOrder, LittleEndian};
use memchr::memmem;
use roxmltree::Node;

use super::oldoffice::Cfb;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt};
use crate::types::Office;
use crate::{HashType, HashValue};

pub struct OfficeExtractor;

const IRM_MESSAGE: &str = "Office document is protected with Information Rights Management (IRM/Purview); the content key is released by the Rights Management service, not derived from a password";

fn is_irm(cfb: &Cfb) -> bool {
    !cfb.has_stream("EncryptionInfo")
        && (cfb.has_stream("EncryptedPackage")
            || cfb.has_stream_prefix("EUL-")
            || cfb.has_stream("\u{9}DRMContent"))
}

fn attribute<'a>(node: Node<'a, 'a>, name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|attribute| attribute.name() == name)
        .map(|attribute| attribute.value())
}

fn required<'a>(node: Node<'a, 'a>, name: &str) -> Result<&'a str, ExtractError> {
    attribute(node, name)
        .ok_or_else(|| ExtractError::Invalid(format!("missing Office attribute `{name}`")))
}

fn decode_base64(value: &str, name: &str) -> Result<Vec<u8>, ExtractError> {
    STANDARD
        .decode(value)
        .map_err(|error| ExtractError::Invalid(format!("invalid Office {name}: {error}")))
}

/// Namespace of the password key encryptor; a certificate encryptor's
/// `encryptedKey` sits in another namespace and holds no password data.
const PASSWORD_ENCRYPTOR: &str = "http://schemas.microsoft.com/office/2006/keyEncryptor/password";

fn agile_hashes(xml: &str) -> Result<Vec<Office>, ExtractError> {
    let document = super::parse_xml(xml)
        .map_err(|error| ExtractError::Invalid(format!("invalid Office XML: {error}")))?;
    let mut hashes = Vec::new();
    for node in document.descendants().filter(|node| {
        node.is_element()
            && node.tag_name().name() == "encryptedKey"
            && node.tag_name().namespace() == Some(PASSWORD_ENCRYPTOR)
    }) {
        let spin_count = required(node, "spinCount")?
            .parse::<u32>()
            .map_err(|_| ExtractError::Invalid("invalid Office spin count".to_owned()))?;
        let key_size = required(node, "keyBits")?
            .parse::<u32>()
            .map_err(|_| ExtractError::Invalid("invalid Office key size".to_owned()))?;
        let salt_size = required(node, "saltSize")?
            .parse::<u32>()
            .map_err(|_| ExtractError::Invalid("invalid Office salt size".to_owned()))?;
        let algorithm = required(node, "hashAlgorithm")?;
        let year = match algorithm {
            "SHA1" => 2010,
            "SHA512" => 2013,
            other => {
                return Err(ExtractError::Unsupported(format!(
                    "unsupported Office hash algorithm {other}"
                )));
            }
        };
        let cipher = required(node, "cipherAlgorithm")?;
        if !cipher.contains("AES") {
            return Err(ExtractError::Unsupported(format!(
                "unsupported Office cipher {cipher}"
            )));
        }
        let salt = decode_base64(required(node, "saltValue")?, "salt")?;
        if salt.len() != salt_size as usize {
            return Err(ExtractError::Invalid(
                "Office salt length does not match its header".to_owned(),
            ));
        }
        let verifier = decode_base64(required(node, "encryptedVerifierHashInput")?, "verifier")?;
        let verifier_hash = decode_base64(
            required(node, "encryptedVerifierHashValue")?,
            "verifier hash",
        )?;
        let expected = 32;
        if verifier_hash.len() < expected {
            return Err(ExtractError::Invalid(
                "Office verifier hash is too short".to_owned(),
            ));
        }
        hashes.push(Office {
            year,
            spin_count,
            key_size,
            salt_size,
            salt,
            verifier,
            verifier_hash: verifier_hash[..expected].to_vec(),
        });
    }
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "Office document is protected with a certificate key encryptor; the content key is wrapped to an X.509 key, not derived from a password".to_owned(),
        ));
    }
    Ok(hashes)
}

fn standard_hash(data: &[u8]) -> Result<Office, ExtractError> {
    if data.len() < 36 {
        return Err(ExtractError::Invalid(
            "truncated Office encryption header".to_owned(),
        ));
    }
    let mut cursor = data;
    let mut header_len = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    let _skip_flags = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    header_len = header_len.saturating_sub(4);
    let _size_extra = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    header_len = header_len.saturating_sub(4);
    let _alg_id = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    header_len = header_len.saturating_sub(4);
    let _alg_hash = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    header_len = header_len.saturating_sub(4);
    let key_size = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    header_len = header_len.saturating_sub(4);
    let _provider = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    header_len = header_len.saturating_sub(4);
    let _unused = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    header_len = header_len.saturating_sub(4);
    let _unused = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    header_len = header_len.saturating_sub(4);
    let csp_len = header_len as usize;
    if cursor.len() < csp_len {
        return Err(ExtractError::Invalid(
            "truncated Office encryption header".to_owned(),
        ));
    }
    cursor = &cursor[csp_len..];
    if cursor.len() < 4 {
        return Err(ExtractError::Invalid(
            "truncated Office verifier".to_owned(),
        ));
    }
    let salt_size = LittleEndian::read_u32(cursor);
    cursor = &cursor[4..];
    if salt_size != 16 {
        return Err(ExtractError::Unsupported(format!(
            "unsupported Office salt size {salt_size}"
        )));
    }
    if cursor.len() < 16 + 16 + 4 {
        return Err(ExtractError::Invalid(
            "truncated Office verifier".to_owned(),
        ));
    }
    let salt = cursor[..16].to_vec();
    cursor = &cursor[16..];
    let verifier = cursor[..16].to_vec();
    cursor = &cursor[16..];
    let verifier_hash_size = LittleEndian::read_u32(cursor) as usize;
    cursor = &cursor[4..];
    let verifier_hash = cursor
        .get(..verifier_hash_size)
        .ok_or_else(|| ExtractError::Invalid("truncated Office verifier hash".to_owned()))?
        .to_vec();
    Ok(Office {
        year: 2007,
        spin_count: u32::try_from(verifier_hash_size)
            .map_err(|_| ExtractError::Invalid("Office verifier hash size".to_owned()))?,
        key_size,
        salt_size,
        salt,
        verifier,
        verifier_hash,
    })
}

/// Access databases and OneNote sections are no OLE files; from Office 2010 on
/// they hold the same encryption XML near their start.
pub(super) const ACCESS_MAGIC: &[u8] = b"Standard ACE DB";
const ONENOTE_MAGIC: &[u8] = &[
    0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d, 0xae, 0xb1, 0x53, 0x78, 0xd0, 0x29, 0x96, 0xd3,
];
const XML_START: &[u8] = b"<?xml version=\"1.0\"";
const XML_END: &[u8] = b"</encryption>";
const XML_WINDOW: u64 = 80 * 1024;

/// Reads the encryption XML of an Access or OneNote file; `None` is another
/// kind of file.
fn embedded(source: &dyn ReadAt) -> Result<Option<Vec<Office>>, ExtractError> {
    let data = source
        .read_vec(0, source.len().min(32))
        .map_err(|error| ExtractError::Invalid(format!("cannot read Office file: {error}")))?;
    let application = if data.get(4..4 + ACCESS_MAGIC.len()) == Some(ACCESS_MAGIC) {
        "Access database"
    } else if data.starts_with(ONENOTE_MAGIC) {
        "OneNote section"
    } else {
        return Ok(None);
    };
    let data = source
        .read_vec(0, source.len().min(XML_WINDOW))
        .map_err(|error| ExtractError::Invalid(format!("cannot read Office file: {error}")))?;
    let xml = memmem::find(&data, XML_START).and_then(|start| {
        let end = memmem::find(&data[start..], XML_END)? + XML_END.len();
        Some(String::from_utf8_lossy(&data[start..start + end]))
    });
    let Some(xml) = xml else {
        return Err(ExtractError::Unsupported(format!(
            "{application} without agile encryption; `oldoffice` reads the RC4 encryption of \
             Access 2007"
        )));
    };
    agile_hashes(&xml).map(Some)
}

fn hashes(source: &dyn ReadAt) -> Result<Vec<Office>, ExtractError> {
    let mut magic = [0u8; 4];
    if source.read_exact_at(0, &mut magic).is_ok() && magic == *b"PK\x03\x04" {
        return Err(ExtractError::Unsupported(
            "Office Open XML document is not encrypted; no password hash to extract".to_owned(),
        ));
    }
    if let Some(hashes) = embedded(source)? {
        return Ok(hashes);
    }
    let cfb = Cfb::parse(source)?;
    let Some(stream) = cfb.stream("EncryptionInfo") else {
        if is_irm(&cfb) {
            return Err(ExtractError::Unsupported(IRM_MESSAGE.to_owned()));
        }
        return Err(ExtractError::Unsupported(
            "missing EncryptionInfo stream".to_owned(),
        ));
    };
    if stream.len() < 8 {
        return Err(ExtractError::Invalid(
            "truncated EncryptionInfo stream".to_owned(),
        ));
    }
    let major = LittleEndian::read_u16(&stream[0..2]);
    let minor = LittleEndian::read_u16(&stream[2..4]);
    let flags = LittleEndian::read_u32(&stream[4..8]);
    if major == 4 && minor == 4 {
        if flags != 0x40 {
            return Err(ExtractError::Unsupported(
                "unsupported Office agile encryption flags".to_owned(),
            ));
        }
        let xml = String::from_utf8_lossy(&stream[8..]);
        let xml = xml.trim_matches('\0').trim_start_matches('\u{feff}');
        return agile_hashes(xml);
    }
    if flags == 16 {
        return Err(ExtractError::Unsupported(
            "Office document delegates decryption to an external COM provider; the key is not in the file".to_owned(),
        ));
    }
    Ok(vec![standard_hash(&stream[8..])?])
}

impl Extractor for OfficeExtractor {
    fn slug(&self) -> &'static str {
        Office::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        if let Ok(Some(_)) = embedded(artifact.primary()) {
            return Probe::yes("Access or OneNote file with agile encryption");
        }
        match Cfb::parse(artifact.primary()) {
            Ok(cfb) if cfb.has_stream("EncryptionInfo") => {
                Probe::yes("OLE compound file with an EncryptionInfo stream")
            }
            Ok(cfb) if is_irm(&cfb) => Probe::unsupported(IRM_MESSAGE),
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let hashes = hashes(artifact.primary())?;
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::MemorySource;

    #[test]
    fn certificate_encryptors_beside_a_password_are_skipped() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption"
    xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"
    xmlns:c="http://schemas.microsoft.com/office/2006/keyEncryptor/certificate">
  <keyEncryptors>
    <keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/certificate">
      <c:encryptedKey encryptedKeyValue="AAAA" X509Certificate="AAAA" certVerifier="AAAA"/>
    </keyEncryptor>
    <keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
      <p:encryptedKey spinCount="100000" saltSize="16" blockSize="16" keyBits="256"
        hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC"
        hashAlgorithm="SHA512" saltValue="AAECAwQFBgcICQoLDA0ODw=="
        encryptedVerifierHashInput="EBESExQVFhcYGRobHB0eHw=="
        encryptedVerifierHashValue="ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="
        encryptedKeyValue="AAAA"/>
    </keyEncryptor>
  </keyEncryptors>
</encryption>"#;
        let hashes = agile_hashes(xml).expect("the password encryptor is read");
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].year, 2013);
        assert_eq!(hashes[0].spin_count, 100_000);

        let access = [
            b"\0\x01\0\0Standard ACE DB\0",
            &[0; 600][..],
            xml.as_bytes(),
        ]
        .concat();
        let onenote = [ONENOTE_MAGIC, &[0; 2000][..], xml.as_bytes(), &[0; 99][..]].concat();
        for file in [access, onenote] {
            let found = embedded(&MemorySource::new(file)).unwrap();
            assert_eq!(found, Some(hashes.clone()));
        }
        let plain = b"\0\x01\0\0Standard ACE DB\0".to_vec();
        assert!(embedded(&MemorySource::new(plain)).is_err());

        let certificate_only = xml.replace(
            r#"<keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">"#,
            "<!--",
        );
        let certificate_only = certificate_only.replace(
            "</keyEncryptor>\n  </keyEncryptors>",
            "-->\n  </keyEncryptors>",
        );
        assert!(agile_hashes(&certificate_only).is_err());
    }
}
