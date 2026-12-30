//! Kerberos 5 etype 17 and 18 AS-REQ pre-authentication extraction.

use std::collections::BTreeSet;

use super::krb5asrep23::kerberos;
use super::krb5pa23::asreq;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe, none_found};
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
        if message.unclear {
            artifact.note_skipped(format!(
                "a Kerberos login of `{}`, whose key salt the capture does not tell",
                message.username.escape_debug()
            ));
            continue;
        }
        let salt = kerberos::salt(message.salt, &message.realm, &message.username);
        // The `$` of a computer account would end the field; the salt has the
        // name that counts.
        let username = message.username.trim_end_matches('$').to_owned();
        records.insert((etype, username, message.realm, salt, message.cipher));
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
            return Err(none_found(
                artifact,
                "no Kerberos AS-REQ etype 17 or 18 pre-authentication messages",
            ));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
