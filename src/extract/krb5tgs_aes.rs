//! Kerberos 5 etype 17 and 18 TGS-REP extraction.

use std::collections::BTreeSet;

use super::krb5asrep23::kerberos;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Krb5TgsAes;
use crate::{HashType, HashValue};

const ETYPES: [i32; 2] = [17, 18];

pub struct Krb5TgsAesExtractor;

fn values(artifact: &Artifact) -> Result<Vec<Krb5TgsAes>, ExtractError> {
    let mut records = BTreeSet::new();
    for message in kerberos::messages(artifact)? {
        if !kerberos::usable(&message, kerberos::Kind::TgsRep, &ETYPES) {
            continue;
        }
        let etype = u8::try_from(message.etype).expect("etype 17 or 18");
        records.insert((
            etype,
            message.username,
            message.realm,
            message.spn,
            message.cipher,
        ));
    }
    Ok(records
        .into_iter()
        .map(|(etype, username, realm, spn, cipher)| {
            let (ciphertext, checksum) = cipher.split_at(cipher.len() - 12);
            Krb5TgsAes {
                etype,
                username: Some(username),
                realm: Some(realm),
                spn,
                salt: None,
                checksum: checksum.try_into().expect("12 bytes"),
                ciphertext: ciphertext.to_vec(),
            }
        })
        .collect())
}

impl Extractor for Krb5TgsAesExtractor {
    fn slug(&self) -> &'static str {
        Krb5TgsAes::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        kerberos::probe_artifact(artifact, kerberos::Kind::TgsRep, &ETYPES)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let values = values(artifact)?;
        if values.is_empty() {
            return Err(ExtractError::Unsupported(
                "no Kerberos TGS-REP etype 17/18 messages".to_owned(),
            ));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
