//! JSON wallet files, including JSON kept as text inside JSON strings.

use serde_json::Value;

use super::{Artifact, ExtractError, Probe, budget_exceeded};

/// How many levels of JSON text inside JSON text are followed.
const NESTED_TEXT: usize = 8;

/// The data without a UTF-8 byte order mark, which editors put in front.
pub(crate) fn skip_bom(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)
}

/// Reads the artifact as one JSON document; `what` names it in errors.
pub(crate) fn document(artifact: &Artifact, what: &str) -> Result<Value, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    serde_json::from_slice(skip_bom(&data))
        .map_err(|error| ExtractError::Invalid(format!("invalid {what} JSON: {error}")))
}

/// Calls `visit` for every value of a document. Text that holds a JSON object
/// or array is followed too; any other text is only text.
pub(crate) fn walk(value: &Value, visit: &mut dyn FnMut(&Value)) {
    walk_text(value, NESTED_TEXT, visit);
}

fn walk_text(value: &Value, nested: usize, visit: &mut dyn FnMut(&Value)) {
    visit(value);
    match value {
        Value::Object(map) => map
            .values()
            .for_each(|value| walk_text(value, nested, visit)),
        Value::Array(values) => values
            .iter()
            .for_each(|value| walk_text(value, nested, visit)),
        Value::String(text) if nested > 0 && text.trim_start().starts_with(['{', '[']) => {
            if let Ok(value) = serde_json::from_str(text) {
                walk_text(&value, nested - 1, visit);
            }
        }
        _ => {}
    }
}

/// Whether a file too large to probe whole looks like JSON text and holds one
/// of `keys` near its start or end.
fn large_file_names(artifact: &Artifact, keys: &[&str]) -> bool {
    const PART: u64 = 512 * 1024;
    let source = artifact.primary();
    let starts = source.read_vec(0, source.len().min(64)).is_ok_and(|start| {
        matches!(
            skip_bom(&start).trim_ascii_start().first(),
            Some(b'{' | b'[')
        )
    });
    if !starts {
        return false;
    }
    let Ok(head) = source.read_vec(0, source.len().min(PART)) else {
        return false;
    };
    let tail = source
        .read_vec(source.len().saturating_sub(PART), source.len().min(PART))
        .unwrap_or_default();
    keys.iter().any(|key| {
        [&head, &tail]
            .iter()
            .any(|part| memchr::memmem::find(part, key.as_bytes()).is_some())
    })
}

/// The answer of a probe whose reading failed: `Maybe` if only the read budget
/// ended and the text names one of `keys`.
pub(crate) fn probe_failure(artifact: &Artifact, error: &ExtractError, keys: &[&str]) -> Probe {
    if budget_exceeded(error) && large_file_names(artifact, keys) {
        Probe::maybe("the file is too large to check it whole")
    } else {
        Probe::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_follows_nested_text_and_ignores_text_that_is_not_json() {
        let inner = serde_json::json!({"wanted": 1}).to_string();
        let mut deep = serde_json::json!({ "text": inner });
        for _ in 0..40 {
            deep = serde_json::json!([deep]);
        }
        let document = serde_json::json!({"label": "[old] savings", "deep": deep});
        let mut found = 0;
        walk(&document, &mut |value| {
            found += usize::from(value.get("wanted").is_some());
        });
        assert_eq!(found, 1);
    }
}
