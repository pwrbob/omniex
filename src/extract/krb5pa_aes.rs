//! Kerberos 5 etype 17 and 18 AS-REQ pre-authentication extraction.

use std::collections::BTreeSet;

use super::krb5asrep23::kerberos;
use super::krb5pa23::asreq;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Krb5PaAes;
use crate::{HashType, HashValue};

const ETYPES: [i32; 2] = [17, 18];

pub struct Krb5PaAesExtractor;

fn values(artifact: &Artifact) -> Result<Vec<Krb5PaAes>, ExtractError> {
    let mut records = BTreeSet::new();
    for message in asreq::messages(artifact)? {
        if !asreq::usable_for(&message, &ETYPES) {
            continue;
        }
        let etype = u8::try_from(message.etype).expect("etype 17 or 18");
        let salt = kerberos::salt(message.salt, &message.realm, &message.username);
        records.insert((etype, message.username, message.realm, salt, message.cipher));
    }
    Ok(records
        .into_iter()
        .map(|(etype, username, realm, salt, cipher)| {
            let (timestamp, checksum) = cipher.split_at(cipher.len() - 12);
            Krb5PaAes {
                etype,
                username,
                realm,
                salt,
                timestamp: timestamp.to_vec(),
                checksum: checksum.try_into().expect("12 bytes"),
            }
        })
        .collect())
}

impl Extractor for Krb5PaAesExtractor {
    fn slug(&self) -> &'static str {
        Krb5PaAes::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        asreq::probe_artifact(artifact, &ETYPES)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let values = values(artifact)?;
        if values.is_empty() {
            return Err(ExtractError::Unsupported(
                "no Kerberos AS-REQ etype 17 or 18 pre-authentication messages".to_owned(),
            ));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
