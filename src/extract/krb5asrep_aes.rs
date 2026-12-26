//! Kerberos 5 etype 17 and 18 AS-REP extraction.

use std::collections::BTreeSet;

use super::krb5asrep23::kerberos;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Krb5AsrepAes;
use crate::{HashType, HashValue};

const ETYPES: [i32; 2] = [17, 18];

pub struct Krb5AsrepAesExtractor;

fn values(artifact: &Artifact) -> Result<Vec<Krb5AsrepAes>, ExtractError> {
    let mut records = BTreeSet::new();
    for message in kerberos::messages(artifact)? {
        if !kerberos::usable(&message, kerberos::Kind::AsRep, &ETYPES) {
            continue;
        }
        let etype = u8::try_from(message.etype).expect("etype 17 or 18");
        let announced = message
            .salts
            .iter()
            .find(|(salt_etype, _)| *salt_etype == message.etype)
            .map(|(_, salt)| salt.clone());
        let salt = kerberos::salt(announced, &message.realm, &message.username);
        records.insert((etype, message.username, message.realm, salt, message.cipher));
    }
    Ok(records
        .into_iter()
        .map(|(etype, username, realm, salt, cipher)| {
            let (ciphertext, checksum) = cipher.split_at(cipher.len() - 12);
            Krb5AsrepAes {
                etype,
                username: Some(username),
                realm: Some(realm),
                salt,
                checksum: checksum.try_into().expect("12 bytes"),
                ciphertext: ciphertext.to_vec(),
            }
        })
        .collect())
}

impl Extractor for Krb5AsrepAesExtractor {
    fn slug(&self) -> &'static str {
        Krb5AsrepAes::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        kerberos::probe_artifact(artifact, kerberos::Kind::AsRep, &ETYPES)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let values = values(artifact)?;
        if values.is_empty() {
            return Err(ExtractError::Unsupported(
                "no Kerberos AS-REP etype 17/18 messages".to_owned(),
            ));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
