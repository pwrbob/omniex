//! Kerberos 5 etype 17 and 18 TGS-REP extraction.
//!
//! An AES ticket is encrypted with the service account's key, salted with
//! the ticket's realm and the account's name. The TGS-REP names only the
//! client and the SPN, so the account is an extraction option.

use std::collections::BTreeSet;

use super::krb5asrep23::kerberos;
use super::{Artifact, ExtractError, Extracted, Extractor, OptionSpec, Probe};
use crate::types::Krb5TgsAes;
use crate::{HashType, HashValue};

const ETYPES: [i32; 2] = [17, 18];

const OPTIONS: &[OptionSpec] = &[OptionSpec::value(
    "account",
    "Service account (sAMAccountName) whose key encrypts the tickets; a TGS-REP names only the SPN",
)];

const NEEDS_ACCOUNT: &str = "AES service tickets are salted with the service account's name, which a TGS-REP does not carry; pass `--opt account=`";

pub struct Krb5TgsAesExtractor;

fn account(artifact: &Artifact) -> Option<&str> {
    artifact
        .option("account")
        .map(str::trim)
        .filter(|account| !account.is_empty())
}

fn values(artifact: &Artifact) -> Result<Vec<Krb5TgsAes>, ExtractError> {
    let messages: Vec<_> = kerberos::messages(artifact)?
        .into_iter()
        .filter(|message| kerberos::usable(message, kerberos::Kind::TgsRep, &ETYPES))
        .collect();
    if messages.is_empty() {
        return Ok(Vec::new());
    }
    let account =
        account(artifact).ok_or_else(|| ExtractError::Unsupported(NEEDS_ACCOUNT.to_owned()))?;
    let spns: BTreeSet<_> = messages.iter().map(|message| message.spn.clone()).collect();
    if spns.len() > 1 {
        return Err(ExtractError::Unsupported(
            "the artifact holds tickets for several SPNs, and `--opt account=` names one service account".to_owned(),
        ));
    }
    let mut records = BTreeSet::new();
    for message in messages {
        let Some(realm) = message.ticket_realm else {
            continue;
        };
        let etype = u8::try_from(message.etype).expect("etype 17 or 18");
        let salt = kerberos::salt(None, &realm, account);
        records.insert((etype, realm, message.spn, salt, message.cipher));
    }
    Ok(records
        .into_iter()
        .map(|(etype, realm, spn, salt, cipher)| {
            let (ciphertext, checksum) = cipher.split_at(cipher.len() - 12);
            Krb5TgsAes {
                etype,
                username: Some(account.to_owned()),
                realm: Some(realm),
                spn,
                salt,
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

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match kerberos::probe_artifact(artifact, kerberos::Kind::TgsRep, &ETYPES) {
            Probe::Yes(_) if account(artifact).is_none() => Probe::maybe(NEEDS_ACCOUNT),
            probe => probe,
        }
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
