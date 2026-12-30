//! Bisq (bitcoinj) wallet extraction.

use super::bitcoinj::{self, Found};
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Bisq;
use crate::{HashType, HashValue};

pub struct BisqExtractor;

/// Bisq derives its keys with this parallelism; bitcoinj's own default, which
/// MultiBit Classic keeps, is 1. Nothing else tells the two files apart.
pub(super) const PARALLELISM: u32 = 6;

impl Extractor for BisqExtractor {
    fn slug(&self) -> &'static str {
        Bisq::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match bitcoinj::read(artifact) {
            Ok(Found::Encrypted(wallet)) if wallet.p == PARALLELISM => {
                Probe::yes("Bisq scrypt wallet")
            }
            Err(error) if bitcoinj::is_large_wallet(artifact, &error) => {
                Probe::maybe("a bitcoinj wallet too large to read whole")
            }
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let wallet = match bitcoinj::read(artifact)? {
            Found::Encrypted(wallet) => wallet,
            Found::NoKey(error) => return Err(error),
        };
        let small = |value: u32| {
            u8::try_from(value)
                .map_err(|_| ExtractError::Unsupported("Bisq scrypt parameter".to_owned()))
        };
        let (r, p) = (small(wallet.r)?, small(wallet.p)?);
        Ok(wallet
            .keys
            .into_iter()
            .map(|digest| {
                Box::new(Bisq {
                    version: 3,
                    n: wallet.n,
                    r,
                    p,
                    salt: wallet.salt,
                    digest,
                }) as Box<dyn HashValue>
            })
            .collect())
    }
}
