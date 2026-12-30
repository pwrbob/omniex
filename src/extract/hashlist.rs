//! Plain hash lists, one hash per line or in `user:hash` form.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, decode_text, probe_text};
use crate::types::{
    Blake2b, Blake2s256, EdonR, Fugue, Gost, Groestl, Hamsi, Has160, Jh, Keccak, Lm, Luffa, Md2,
    Md4, Md5, Md6, Mdc2, Panama, RadioGatun, Ripemd, Sha0, Sha1, Sha3, Sha224, Sha256, Sha384,
    Sha512, Shabal, Shavite3, Simd, Skein512, Sm3, Snefru, Streebog, Tiger, Whirlpool,
};
use crate::{HashType, HashValue, Parse, ParseOptions};

/// The hash of a pwdump line, `user:RID:LM:NT:comment:home:`, as secretsdump
/// and hashdump write it, for the type with the given slug.
fn pwdump(line: &str, slug: &str) -> Option<Option<String>> {
    let fields: Vec<_> = line.split(':').collect();
    let [_, rid, lm, nt, _, _, _] = fields[..] else {
        return None;
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(rid) || lm.len() != 32 || nt.len() != 32 {
        return None;
    }
    Some(match slug {
        "lm" => Some(lm.to_owned()),
        "ntlm" => Some(nt.to_owned()),
        _ => None,
    })
}

/// The text of each entry that may be a hash of the type with the given slug.
fn candidates(text: &str, slug: &str) -> Vec<String> {
    let mut values = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match pwdump(line, slug) {
            // The two halves of an LM hash are cracked by themselves.
            Some(Some(hash)) if slug == "lm" => {
                let halves = hash.split_at_checked(16);
                values.extend(
                    halves
                        .into_iter()
                        .flat_map(|(first, second)| [first, second])
                        .filter(|half| !half.eq_ignore_ascii_case(EMPTY_LM))
                        .map(str::to_owned),
                );
            }
            Some(hash) => values.extend(hash),
            None => {
                let hash = line.rsplit_once(':').map_or(line, |(_, hash)| hash.trim());
                values.push(hash.to_owned());
            }
        }
    }
    values
}

/// The LM hash of an empty half, which stands for no LM hash at all.
const EMPTY_LM: &str = "aad3b435b51404ee";

pub(crate) fn extract_from_data<T>(data: Vec<u8>) -> Result<Vec<T>, ExtractError>
where
    T: Parse + HashValue + HashType + 'static,
{
    let opts = ParseOptions::default();
    let hashes: Vec<T> = candidates(&decode_text(data, "hash list")?, T::SLUG)
        .iter()
        .filter_map(|value| T::parse(value, &opts).ok())
        .collect();
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no matching hashes found".to_owned(),
        ));
    }
    Ok(hashes)
}

fn read_data(artifact: &Artifact) -> Result<Vec<u8>, ExtractError> {
    artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })
}

fn extract<T>(artifact: &Artifact) -> Result<Vec<T>, ExtractError>
where
    T: Parse + HashValue + HashType + 'static,
{
    extract_from_data::<T>(read_data(artifact)?)
}

pub(crate) fn probe<T>(artifact: &Artifact) -> Probe
where
    T: Parse + HashValue + HashType + 'static,
{
    match probe_text(artifact, "hash list entry", extract::<T>) {
        Probe::Yes(reason) => Probe::maybe(reason),
        other => other,
    }
}

macro_rules! list_extractor {
    ($name:ident, $ty:ty) => {
        pub struct $name;
        impl Extractor for $name {
            fn slug(&self) -> &'static str {
                <$ty>::SLUG
            }

            fn exact(&self) -> bool {
                false
            }
            fn probe(&self, artifact: &Artifact) -> Probe {
                probe::<$ty>(artifact)
            }
            fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
                Ok(extract::<$ty>(artifact)?
                    .into_iter()
                    .map(|hash| Box::new(hash) as Box<dyn HashValue>)
                    .collect())
            }
        }
    };
}

list_extractor!(LmExtractor, Lm);
list_extractor!(Md4Extractor, Md4);
list_extractor!(Md5Extractor, Md5);
list_extractor!(RipemdExtractor, Ripemd);
list_extractor!(Sha1Extractor, Sha1);
list_extractor!(Sha224Extractor, Sha224);
list_extractor!(Sha256Extractor, Sha256);
list_extractor!(Sha384Extractor, Sha384);
list_extractor!(Sha512Extractor, Sha512);
list_extractor!(GostExtractor, Gost);
list_extractor!(KeccakExtractor, Keccak);
list_extractor!(Md2Extractor, Md2);
list_extractor!(Sha0Extractor, Sha0);
list_extractor!(Sha3Extractor, Sha3);
list_extractor!(Sm3Extractor, Sm3);
list_extractor!(Skein512Extractor, Skein512);
list_extractor!(StreebogExtractor, Streebog);
list_extractor!(TigerExtractor, Tiger);
list_extractor!(WhirlpoolExtractor, Whirlpool);
list_extractor!(Blake2bExtractor, Blake2b);
list_extractor!(Blake2s256Extractor, Blake2s256);
list_extractor!(EdonRExtractor, EdonR);
list_extractor!(Has160Extractor, Has160);
list_extractor!(Mdc2Extractor, Mdc2);
list_extractor!(Md6Extractor, Md6);
list_extractor!(PanamaExtractor, Panama);
list_extractor!(RadioGatunExtractor, RadioGatun);
list_extractor!(SnefruExtractor, Snefru);
list_extractor!(FugueExtractor, Fugue);
list_extractor!(GroestlExtractor, Groestl);
list_extractor!(HamsiExtractor, Hamsi);
list_extractor!(JhExtractor, Jh);
list_extractor!(LuffaExtractor, Luffa);
list_extractor!(ShabalExtractor, Shabal);
list_extractor!(Shavite3Extractor, Shavite3);
list_extractor!(SimdExtractor, Simd);
