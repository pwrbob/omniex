//! Parses a hash string with every registered type and checks that rendering
//! is a fixed point: parsing a rendered value renders the same string again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use omniex::registry;
use omniex::{ParseOptions, RenderOptions, Tool};

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let parse = ParseOptions::default();
    for descriptor in registry::all() {
        let Ok(value) = registry::parse(descriptor, input, &parse) else {
            continue;
        };
        let _ = value.describe();
        for tool in [Tool::Hashcat, Tool::John] {
            let render = RenderOptions {
                tool,
                ..RenderOptions::default()
            };
            let Ok(rendered) = value.render(&render) else {
                continue;
            };
            let reparsed = registry::parse(descriptor, &rendered, &parse).unwrap_or_else(|error| {
                panic!(
                    "{}: rendered {tool:?} string does not parse: {error}\ninput: {input:?}\nrendered: {rendered:?}",
                    descriptor.slug
                )
            });
            let again = reparsed.render(&render).unwrap_or_else(|error| {
                panic!(
                    "{}: reparsed value does not render for {tool:?}: {error}",
                    descriptor.slug
                )
            });
            assert_eq!(
                again, rendered,
                "{}: {tool:?} rendering is not stable for input {input:?}",
                descriptor.slug
            );
        }
    }
});
