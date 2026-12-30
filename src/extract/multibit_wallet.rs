//! MultiBit Classic `.wallet` (bitcoinj protobuf) extraction.

use super::bitcoinj::{self, Found};
use super::{Artifact, ExtractError, Extracted, Extractor, Probe, bisq};
use crate::types::MultibitWallet;
use crate::{HashType, HashValue};

pub struct MultibitWalletExtractor;

impl Extractor for MultibitWalletExtractor {
    fn slug(&self) -> &'static str {
        MultibitWallet::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match bitcoinj::read(artifact) {
            Ok(Found::Encrypted(wallet)) if wallet.p == bisq::PARALLELISM => Probe::No,
            Ok(Found::Encrypted(_)) => Probe::yes("MultiBit Classic protobuf wallet"),
            Ok(Found::NoKey(error)) => Probe::unsupported(error.to_string()),
            Err(error) if bitcoinj::is_large_wallet(artifact, &error) => {
                Probe::maybe("a bitcoinj wallet too large to read whole")
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let wallet = match bitcoinj::read(artifact)? {
            Found::Encrypted(wallet) => wallet,
            Found::NoKey(error) => return Err(error),
        };
        Ok(wallet
            .keys
            .into_iter()
            .map(|digest| {
                Box::new(MultibitWallet {
                    n: wallet.n,
                    r: wallet.r,
                    p: wallet.p,
                    salt: wallet.salt,
                    digest,
                }) as Box<dyn HashValue>
            })
            .collect())
    }
}
