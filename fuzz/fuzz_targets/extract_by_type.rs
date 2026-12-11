//! Runs one extractor directly, without requiring its probe to accept the input.
//!
//! The input is `<slug>\n<artifact bytes>`, so corpus entries stay valid when
//! extractors are added or reordered.

#![no_main]

use libfuzzer_sys::fuzz_target;
use omniex::extract::{self, Artifact};
use omniex::{RenderOptions, Tool};

fuzz_target!(|data: &[u8]| {
    let Some(split) = data.iter().position(|&byte| byte == b'\n') else {
        return;
    };
    let Ok(slug) = std::str::from_utf8(&data[..split]) else {
        return;
    };
    let Some(extractor) = extract::by_slug(slug) else {
        return;
    };
    let artifact = Artifact::from_bytes("fuzz", data[split + 1..].to_vec());
    let _ = extractor.probe(&artifact);
    let Ok(values) = extractor.extract(&artifact) else {
        return;
    };
    for value in values {
        let _ = value.describe();
        for tool in [Tool::Hashcat, Tool::John] {
            let opts = RenderOptions {
                tool,
                ..RenderOptions::default()
            };
            if value.streams() {
                let _ = value.render_to(&opts, &mut std::io::sink());
            } else {
                let _ = value.render(&opts);
            }
        }
    }
});
