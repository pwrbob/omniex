//! Legacy WPA PMKID extraction from packet captures.
//!
//! Legacy mode `16800` serializes the same PMKID record as the older
//! colon-separated `pmkid:ap:sta:essid` line. Handshakes have no legacy
//! representation, so only PMKID records are produced here.

use super::wpa_pmkid::scan_for_pmkids;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::WpaPmkidLegacy;
use crate::{HashType, HashValue};

pub struct WpaPmkidLegacyExtractor;

impl Extractor for WpaPmkidLegacyExtractor {
    fn slug(&self) -> &'static str {
        WpaPmkidLegacy::SLUG
    }

    /// `wpa-pmkid` finds the same records, in the line the tools prefer.
    fn exact(&self) -> bool {
        false
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match scan_for_pmkids(artifact) {
            Ok((records, _)) if !records.is_empty() => {
                Probe::maybe("WPA PMKID records, which `wpa-pmkid` extracts for current modes")
            }
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (records, end) = scan_for_pmkids(artifact)?;
        if records.is_empty() {
            return Err(end.error("no WPA PMKID records"));
        }
        Ok(records
            .into_iter()
            .map(|(access_point, station, pmkid, essid)| {
                Box::new(WpaPmkidLegacy {
                    pmkid,
                    access_point,
                    station,
                    essid,
                }) as Box<dyn HashValue>
            })
            .collect())
    }
}
