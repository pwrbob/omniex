//! Rules that keep one logical hash in one type.
//!
//! Known exceptions are listed with a reason in `registry_exceptions.toml`.
//! A change to either file needs a maintainer; see "Merging" in
//! `internals/DEVELOPMENT.md`.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::VECTORS;
use omniex::{Mode, ParseOptions, registry};
use toml::{Table, Value};

const ADVICE: &str = "Merge the types if they describe the same hash (AGENTS.md, \"Adding a hash \
                      type\"). Otherwise a maintainer has to approve an entry with a reason in \
                      tests/registry_exceptions.toml.";

/// Names that say nothing about the value, so the text is likely unparsed.
const VAGUE_NAMES: &[&str] = &[
    "blob",
    "body",
    "content",
    "contents",
    "data",
    "details",
    "extra",
    "fields",
    "hash",
    "header",
    "line",
    "parameters",
    "params",
    "parts",
    "payload",
    "raw",
    "record",
    "remainder",
    "rest",
    "text",
    "value",
];

fn exceptions() -> Table {
    include_str!("registry_exceptions.toml")
        .parse()
        .expect("registry_exceptions.toml is valid TOML")
}

fn types(entry: &Value) -> BTreeSet<&str> {
    let listed = entry["types"].as_array().expect("`types` is a list");
    let types: BTreeSet<&str> = listed
        .iter()
        .map(|slug| slug.as_str().expect("a type name"))
        .collect();
    assert_eq!(types.len(), listed.len(), "a type is listed twice: {entry}");
    types
}

fn assert_none(problems: &[String], rule: &str) {
    assert!(
        problems.is_empty(),
        "{rule}:\n  {}\n{ADVICE}",
        problems.join("\n  ")
    );
}

fn types_by_mode() -> BTreeMap<String, BTreeSet<&'static str>> {
    let mut owners: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for descriptor in registry::all() {
        for mode in descriptor.all_modes {
            let key = match mode {
                Mode::Hashcat(number) => format!("hashcat {number}"),
                Mode::John(format) => (*format).to_owned(),
            };
            owners.entry(key).or_default().insert(descriptor.slug);
        }
    }
    owners.retain(|_, slugs| slugs.len() > 1);
    owners
}

#[test]
fn every_exception_has_a_reason() {
    let exceptions = exceptions();
    let formats = exceptions["shared_formats"].as_table().unwrap().values();
    let lines = exceptions["shared_lines"].as_array().unwrap().iter();
    let reasons = formats
        .chain(lines)
        .map(|entry| &entry["reason"])
        .chain(exceptions["text_fields"].as_table().unwrap().values());
    for reason in reasons {
        let reason = reason.as_str().expect("a reason is text");
        assert!(reason.trim().len() >= 20, "not a reason: `{reason}`");
    }
}

#[test]
fn a_hashcat_mode_belongs_to_one_type() {
    let problems: Vec<String> = types_by_mode()
        .iter()
        .filter(|(mode, _)| mode.starts_with("hashcat "))
        .map(|(mode, slugs)| format!("{mode}: {slugs:?}"))
        .collect();
    assert!(
        problems.is_empty(),
        "several types name one hashcat mode; merge them, there are no exceptions:\n  {}",
        problems.join("\n  ")
    );
}

#[test]
fn a_john_format_belongs_to_one_type_or_is_listed() {
    let exceptions = exceptions();
    let listed = exceptions["shared_formats"].as_table().unwrap();
    let mut shared = types_by_mode();
    shared.retain(|mode, _| !mode.starts_with("hashcat "));

    let mut problems = Vec::new();
    for (format, slugs) in &shared {
        let known = listed.get(format).map(types).unwrap_or_default();
        if known != *slugs {
            problems.push(format!("{format}: {slugs:?}, listed are {known:?}"));
        }
    }
    for format in listed.keys().filter(|format| !shared.contains_key(*format)) {
        problems.push(format!("{format}: listed, but no longer shared"));
    }
    assert_none(&problems, "several types name one John format");
}

#[test]
fn a_line_belongs_to_one_type_or_is_listed() {
    let exceptions = exceptions();
    let groups: Vec<BTreeSet<&str>> = exceptions["shared_lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(types)
        .collect();
    let options = ParseOptions::default();

    let mut overlaps: BTreeMap<(&str, &str), String> = BTreeMap::new();
    for vector in VECTORS {
        let hashcat = vector.hashcat.iter().map(|entry| entry.text());
        let john = vector.john.iter().map(|entry| entry.text());
        for line in hashcat.chain(john) {
            for descriptor in registry::all() {
                if descriptor.slug != vector.slug
                    && registry::parse(descriptor, &line, &options).is_ok()
                {
                    overlaps
                        .entry((vector.slug, descriptor.slug))
                        .or_insert_with(|| line.chars().take(80).collect());
                }
            }
        }
    }

    let mut problems = Vec::new();
    for ((owner, other), line) in &overlaps {
        if !groups
            .iter()
            .any(|group| group.contains(owner) && group.contains(other))
        {
            problems.push(format!("`{other}` parses a line of `{owner}`: {line}"));
        }
    }
    for group in &groups {
        for slug in group {
            let overlapping = overlaps.keys().any(|(owner, other)| {
                (owner == slug && group.contains(other)) || (other == slug && group.contains(owner))
            });
            if !overlapping {
                problems.push(format!(
                    "`{slug}` is listed, but shares no line with its group"
                ));
            }
        }
    }
    assert_none(&problems, "several types parse one line");
}

#[test]
fn text_fields_say_what_they_hold() {
    let exceptions = exceptions();
    let listed = exceptions["text_fields"].as_table().unwrap();

    let mut found = BTreeSet::new();
    for descriptor in registry::all() {
        for field in descriptor.fields {
            if field.ty.contains("String") && VAGUE_NAMES.contains(&field.name) {
                found.insert(format!("{}.{}", descriptor.slug, field.name));
            }
        }
    }
    let listed: BTreeSet<String> = listed.keys().cloned().collect();
    let problems: Vec<String> = found
        .difference(&listed)
        .map(|field| format!("`{field}` is text; decode it into fields of their real types"))
        .chain(
            listed
                .difference(&found)
                .map(|field| format!("`{field}` is listed, but is no such text field")),
        )
        .collect();
    assert_none(
        &problems,
        "a text field may hold an unparsed part of a hash",
    );
}
