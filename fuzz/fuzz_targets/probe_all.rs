//! Auto-detection over arbitrary bytes, then the CLI's extract-and-render path.

#![no_main]

use libfuzzer_sys::fuzz_target;
use omniex::extract::{self, Artifact, Selection};
use omniex::{RenderOptions, Tool};

fuzz_target!(|data: &[u8]| {
    let artifact = Artifact::from_bytes("fuzz", data.to_vec());
    let Selection::Unique(extractor) = extract::select(extract::EXTRACTORS, &artifact) else {
        return;
    };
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
