//! Kerberos 5 etype 17/18 database extraction.

use omniex::extract::{Artifact, ExtractError, Extracted, Extractor, Probe};
use omniex::types::Krb5DbAes;
use omniex::{HashType, HashValue};

use super::krb5db::{OPTIONS, account, probe_for, records};

const ETYPES: [u8; 2] = [17, 18];

pub struct Krb5DbAesExtractor;

impl Extractor for Krb5DbAesExtractor {
    fn options(&self) -> &'static [omniex::extract::OptionSpec] {
        OPTIONS
    }

    fn slug(&self) -> &'static str {
        Krb5DbAes::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe_for(artifact, &ETYPES)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(records(artifact, &ETYPES)?
            .into_iter()
            .map(|record| {
                let (username, realm, salt) = account(&record);
                Box::new(Krb5DbAes {
                    etype: record.etype,
                    username,
                    realm,
                    spn: None,
                    salt,
                    key: record.key,
                }) as Box<dyn HashValue>
            })
            .collect())
    }
}
