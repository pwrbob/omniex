//! Kerberos 5 etype 23 AS-REQ pre-authentication extraction.
//!
//! The DER reader lives in [`asreq`] so the etype 17 and 18 extractors share
//! one AS-REQ parser.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe};
use crate::types::Krb5pa23;
use crate::{HashType, HashValue};

pub(crate) mod asreq {
    //! Minimal Kerberos 5 DER decoder for AS-REQ pre-authentication messages.

    use std::collections::HashMap;

    use crate::extract::krb5asrep23::kerberos;
    use crate::extract::streams::{self, Flow};
    use crate::extract::{Artifact, ExtractError, Probe, ReadAt, net};

    const AS_REQ: u8 = 0x6a;
    const KRB_ERROR: u8 = 0x7e;
    const PA_ETYPE_INFO: i64 = 11;
    const PA_ETYPE_INFO2: i64 = 19;
    const MAX_RAW_MESSAGE: u64 = 1024 * 1024;
    const PA_ENC_TIMESTAMP: i64 = 2;
    const AS_REQ_MSG_TYPE: i64 = 10;

    #[derive(Debug, Clone)]
    pub(crate) struct Message {
        pub(crate) etype: i32,
        pub(crate) realm: String,
        pub(crate) username: String,
        pub(crate) cipher: Vec<u8>,
        /// The salt the KDC announced for this principal and etype in a
        /// KRB-ERROR, when the capture holds one.
        pub(crate) salt: Option<String>,
        /// The KDC announced salts in this realm without telling whose, and
        /// none fits the name.
        pub(crate) unclear: bool,
    }

    /// Salts kept from replies whose request the capture lacks.
    const MAX_UNNAMED: usize = 1024;

    /// Salts a KRB-ERROR announces through PA-ETYPE-INFO2 or PA-ETYPE-INFO.
    struct SaltHint {
        realm: String,
        username: Option<String>,
        salts: Vec<(i32, String)>,
    }

    fn tlv(data: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
        let tag = *data.get(offset)?;
        let first = *data.get(offset + 1)?;
        let (length, body) = if first & 0x80 == 0 {
            (usize::from(first), offset + 2)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let bytes = data.get(offset + 2..offset + 2 + count)?;
            let mut length = 0usize;
            for byte in bytes {
                length = (length << 8) | usize::from(*byte);
            }
            (length, offset + 2 + count)
        };
        if length > data.len().checked_sub(body)? {
            return None;
        }
        Some((tag, &data[body..body + length], body + length))
    }

    fn fields(content: &[u8]) -> Option<Vec<(u8, &[u8])>> {
        let mut result = Vec::new();
        let mut offset = 0;
        while offset < content.len() {
            let (tag, value, next) = tlv(content, offset)?;
            result.push((tag, value));
            offset = next;
        }
        Some(result)
    }

    fn single(value: &[u8], expected: u8) -> Option<&[u8]> {
        let (tag, inner, _) = tlv(value, 0)?;
        (tag == expected).then_some(inner)
    }

    fn integer(content: &[u8]) -> Option<i64> {
        if content.is_empty() || content.len() > 8 {
            return None;
        }
        let mut value = if content[0] & 0x80 != 0 { -1i64 } else { 0 };
        for byte in content {
            value = (value << 8) | i64::from(*byte);
        }
        Some(value)
    }

    fn string(value: &[u8]) -> Option<String> {
        let content = single(value, 0x1b)?;
        Some(String::from_utf8_lossy(content).into_owned())
    }

    fn principal(content: &[u8]) -> Option<String> {
        let mut components = Vec::new();
        for (tag, value) in fields(content)? {
            if tag != 0xa1 {
                continue;
            }
            let names = single(value, 0x30)?;
            for (name_tag, name) in fields(names)? {
                if name_tag == 0x1b {
                    components.push(String::from_utf8_lossy(name).into_owned());
                }
            }
        }
        (!components.is_empty()).then(|| components.join("/"))
    }

    fn encrypted(value: &[u8]) -> Option<(i32, Vec<u8>)> {
        let (tag, content, _) = tlv(value, 0)?;
        let content = match tag {
            0x30 => content,
            0x04 => single(content, 0x30)?,
            _ => return None,
        };
        let mut etype = None;
        let mut cipher = None;
        for (tag, field) in fields(content)? {
            match tag {
                0xa0 => etype = Some(integer(single(field, 0x02)?)?),
                0xa2 => cipher = Some(single(field, 0x04)?.to_vec()),
                _ => {}
            }
        }
        Some((i32::try_from(etype?).ok()?, cipher?))
    }

    fn pre_auth(value: &[u8]) -> Option<(i32, Vec<u8>)> {
        let entries = single(value, 0x30)?;
        for (tag, entry) in fields(entries)? {
            if tag != 0x30 {
                continue;
            }
            let mut kind = None;
            let mut data = None;
            for (field_tag, field) in fields(entry)? {
                match field_tag {
                    0xa1 => kind = Some(integer(single(field, 0x02)?)?),
                    0xa2 => data = Some(field),
                    _ => {}
                }
            }
            if kind != Some(PA_ENC_TIMESTAMP) {
                continue;
            }
            return encrypted(data?);
        }
        None
    }

    fn request_body(content: &[u8]) -> Option<(String, String)> {
        let mut realm = None;
        let mut username = None;
        for (tag, value) in fields(content)? {
            match tag {
                0xa1 => username = principal(single(value, 0x30)?),
                0xa2 => realm = string(value),
                _ => {}
            }
        }
        Some((username?, realm?))
    }

    /// The client name and realm of an AS-REQ, and its pre-authentication data
    /// if it carries any.
    struct Request {
        username: String,
        realm: String,
        auth: Option<(i32, Vec<u8>)>,
    }

    fn parse_request(data: &[u8]) -> Option<Request> {
        let (tag, content, _) = tlv(data, 0)?;
        if tag != AS_REQ {
            return None;
        }
        let content = single(content, 0x30)?;
        let mut message_type = None;
        let mut auth = None;
        let mut body = None;
        for (field, value) in fields(content)? {
            match field {
                0xa2 => message_type = Some(integer(single(value, 0x02)?)?),
                0xa3 => auth = pre_auth(value),
                0xa4 => body = Some(request_body(single(value, 0x30)?)?),
                _ => {}
            }
        }
        if message_type? != AS_REQ_MSG_TYPE {
            return None;
        }
        let (username, realm) = body?;
        if username.is_empty() || realm.is_empty() {
            return None;
        }
        Some(Request {
            username,
            realm,
            auth,
        })
    }

    fn message(request: &Request) -> Option<Message> {
        let (etype, cipher) = request.auth.clone()?;
        Some(Message {
            etype,
            realm: request.realm.clone(),
            username: request.username.clone(),
            cipher,
            salt: None,
            unclear: false,
        })
    }

    /// ETYPE-INFO2-ENTRY and ETYPE-INFO-ENTRY: `etype [0]`, `salt [1]`.
    fn etype_info(value: &[u8], info2: bool) -> Option<Vec<(i32, String)>> {
        let mut salts = Vec::new();
        for (tag, entry) in fields(single(value, 0x30)?)? {
            if tag != 0x30 {
                continue;
            }
            let mut etype = None;
            let mut salt = None;
            for (field_tag, field) in fields(entry)? {
                match field_tag {
                    0xa0 => etype = integer(single(field, 0x02)?),
                    0xa1 => {
                        let bytes = single(field, if info2 { 0x1b } else { 0x04 })?;
                        salt = Some(String::from_utf8_lossy(bytes).into_owned());
                    }
                    _ => {}
                }
            }
            if let (Some(etype), Some(salt)) = (etype, salt) {
                salts.push((i32::try_from(etype).ok()?, salt));
            }
        }
        Some(salts)
    }

    /// Salts announced by PA-ETYPE-INFO2 and PA-ETYPE-INFO entries in a
    /// METHOD-DATA or padata sequence.
    pub(crate) fn padata_salts(entries: &[u8]) -> Option<Vec<(i32, String)>> {
        let mut salts = Vec::new();
        for (tag, entry) in fields(entries)? {
            if tag != 0x30 {
                continue;
            }
            let mut kind = None;
            let mut value = None;
            for (field_tag, field) in fields(entry)? {
                match field_tag {
                    0xa1 => kind = integer(single(field, 0x02)?),
                    0xa2 => value = Some(single(field, 0x04)?),
                    _ => {}
                }
            }
            match (kind, value) {
                (Some(PA_ETYPE_INFO2), Some(value)) => salts.extend(etype_info(value, true)?),
                (Some(PA_ETYPE_INFO), Some(value)) => salts.extend(etype_info(value, false)?),
                _ => {}
            }
        }
        Some(salts)
    }

    /// Reads the salts from a KRB-ERROR's e-data, such as the
    /// KDC_ERR_PREAUTH_REQUIRED reply that precedes a pre-authenticated
    /// AS-REQ.
    fn parse_error(data: &[u8]) -> Option<SaltHint> {
        let (tag, content, _) = tlv(data, 0)?;
        if tag != KRB_ERROR {
            return None;
        }
        let mut crealm = None;
        let mut cname = None;
        let mut realm = None;
        let mut edata = None;
        for (field, value) in fields(single(content, 0x30)?)? {
            match field {
                0xa7 => crealm = string(value),
                0xa8 => cname = principal(single(value, 0x30)?),
                0xa9 => realm = string(value),
                0xac => edata = Some(single(value, 0x04)?),
                _ => {}
            }
        }
        let salts = padata_salts(single(edata?, 0x30)?)?;
        let realm = crealm.or(realm)?;
        (!salts.is_empty()).then_some(SaltHint {
            realm,
            username: cname,
            salts,
        })
    }

    /// Gives each AS-REQ the salt that the KDC announced for its principal and
    /// etype. A reply without a name fits when its salt ends with the user's
    /// name; otherwise no salt is taken, since it can be another user's.
    fn attach_salts(messages: &mut [Message], hints: &[SaltHint]) {
        let mut named: HashMap<(String, String, i32), &String> = HashMap::new();
        let mut unnamed: HashMap<(String, i32), Vec<&String>> = HashMap::new();
        for hint in hints {
            let realm = hint.realm.to_lowercase();
            for (etype, salt) in &hint.salts {
                match &hint.username {
                    Some(user) => {
                        named
                            .entry((realm.clone(), user.to_lowercase(), *etype))
                            .or_insert(salt);
                    }
                    None => {
                        let salts = unnamed.entry((realm.clone(), *etype)).or_default();
                        if salts.len() < MAX_UNNAMED && !salts.contains(&salt) {
                            salts.push(salt);
                        }
                    }
                }
            }
        }
        for message in messages {
            let realm = message.realm.to_lowercase();
            let name = message.username.to_lowercase();
            let salts = unnamed.get(&(realm.clone(), message.etype));
            let salt = named
                .get(&(realm, name.clone(), message.etype))
                .copied()
                .or_else(|| {
                    let mut salts = salts?.iter().copied();
                    salts.find(|salt| salt.to_lowercase().ends_with(&name))
                });
            message.unclear = salt.is_none() && salts.is_some();
            message.salt = salt.cloned();
        }
    }

    fn raw_message(source: &dyn ReadAt) -> Option<Message> {
        let length = source.len();
        if !(2..=MAX_RAW_MESSAGE).contains(&length) {
            return None;
        }
        let mut header = [0u8; 1];
        source.read_exact_at(0, &mut header).ok()?;
        if header[0] != AS_REQ {
            return None;
        }
        let data = source.read_all().ok()?;
        message(&parse_request(&data)?)
    }

    /// Decodes every Kerberos AS-REQ pre-authentication message in the artifact.
    pub(crate) fn messages(artifact: &Artifact) -> Result<Vec<Message>, ExtractError> {
        let source = artifact.primary();
        if let Some(message) = raw_message(source) {
            return Ok(vec![message]);
        }
        if !net::is_capture(source) {
            return Err(ExtractError::Unsupported(
                "not a Kerberos capture".to_owned(),
            ));
        }
        let mut messages = Vec::new();
        let mut hints = Vec::new();
        let mut requests: HashMap<Flow, Request> = HashMap::new();
        for (flow, data) in streams::kerberos(source)? {
            if let Some(request) = parse_request(&data) {
                messages.extend(message(&request));
                requests.insert(flow, request);
                continue;
            }
            let hint = parse_error(&data).or_else(|| {
                let reply = kerberos::parse_message(&data)?;
                (reply.kind == kerberos::Kind::AsRep && !reply.salts.is_empty()).then_some(
                    SaltHint {
                        realm: reply.realm,
                        username: Some(reply.username),
                        salts: reply.salts,
                    },
                )
            });
            // The request on the same connection tells whom the reply is for;
            // the KDC of a Windows domain does not name the client.
            hints.extend(hint.map(|hint| match requests.get(&flow.reversed()) {
                Some(request) => SaltHint {
                    realm: request.realm.clone(),
                    username: Some(request.username.clone()),
                    salts: hint.salts,
                },
                None => hint,
            }));
        }
        attach_salts(&mut messages, &hints);
        Ok(messages)
    }

    fn usable(message: &Message, etype: i32) -> bool {
        if message.etype != etype {
            return false;
        }
        if etype == 23 {
            message.cipher.len() == 52
        } else {
            matches!(etype, 17 | 18) && (52..=56).contains(&message.cipher.len())
        }
    }

    /// Whether `message` is a pre-authentication message of one of `etypes`
    /// whose ciphertext has the length that etype's hash needs.
    pub(crate) fn usable_for(message: &Message, etypes: &[i32]) -> bool {
        etypes.iter().any(|&etype| usable(message, etype))
    }

    /// Probes for an AS-REQ pre-authentication message of one of `etypes`.
    pub(crate) fn probe_artifact(artifact: &Artifact, etypes: &[i32]) -> Probe {
        match messages(artifact) {
            Ok(messages) => {
                if messages.iter().any(|message| usable_for(message, etypes)) {
                    Probe::yes(if etypes == [23] {
                        "Kerberos AS-REQ etype 23 pre-authentication"
                    } else {
                        "Kerberos AS-REQ etype 17/18 pre-authentication"
                    })
                } else {
                    Probe::No
                }
            }
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{Message, attach_salts, parse_error};

        fn der(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 0x80 {
                out.push(content.len() as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(content.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(content);
            out
        }

        fn int(value: u8) -> Vec<u8> {
            der(0x02, &[value])
        }

        fn kstring(value: &str) -> Vec<u8> {
            der(0x1b, value.as_bytes())
        }

        fn error(cname: Option<&str>, salts: &[(u8, &str)]) -> Vec<u8> {
            let entries: Vec<u8> = salts
                .iter()
                .flat_map(|(etype, salt)| {
                    der(
                        0x30,
                        &[der(0xa0, &int(*etype)), der(0xa1, &kstring(salt))].concat(),
                    )
                })
                .collect();
            let info2 = der(0x30, &entries);
            let pa = der(
                0x30,
                &[der(0xa1, &int(19)), der(0xa2, &der(0x04, &info2))].concat(),
            );
            let edata = der(0x04, &der(0x30, &pa));
            let mut body = vec![
                der(0xa0, &int(5)),
                der(0xa1, &int(30)),
                der(0xa6, &int(25)),
                der(0xa7, &kstring("AD.EXAMPLE.COM")),
            ];
            if let Some(name) = cname {
                let principal = der(
                    0x30,
                    &[der(0xa0, &int(1)), der(0xa1, &der(0x30, &kstring(name)))].concat(),
                );
                body.push(der(0xa8, &principal));
            }
            body.push(der(0xa9, &kstring("AD.EXAMPLE.COM")));
            body.push(der(0xac, &edata));
            der(0x7e, &der(0x30, &body.concat()))
        }

        fn request(username: &str, etype: i32) -> Message {
            Message {
                etype,
                realm: "ad.example.com".to_owned(),
                username: username.to_owned(),
                cipher: vec![0; 56],
                salt: None,
                unclear: false,
            }
        }

        #[test]
        fn preauth_required_salts_reach_the_matching_request() {
            let named = parse_error(&error(
                Some("Administrator"),
                &[
                    (18, "AD.EXAMPLE.COMAdministrator"),
                    (17, "AD.EXAMPLE.COMAdmin17"),
                ],
            ))
            .expect("etype-info2 salts");
            let other = parse_error(&error(Some("bob"), &[(18, "AD.EXAMPLE.COMbob")])).unwrap();
            let mut messages = vec![
                request("administrator", 18),
                request("administrator", 17),
                request("bob", 18),
                request("carol", 18),
            ];
            attach_salts(&mut messages, &[named, other]);
            let salts: Vec<_> = messages.iter().map(|m| m.salt.as_deref()).collect();
            assert_eq!(
                salts,
                [
                    Some("AD.EXAMPLE.COMAdministrator"),
                    Some("AD.EXAMPLE.COMAdmin17"),
                    Some("AD.EXAMPLE.COMbob"),
                    None,
                ]
            );
        }

        #[test]
        fn an_unnamed_hint_applies_only_to_the_name_in_its_salt() {
            let one = parse_error(&error(None, &[(18, "AD.EXAMPLE.COMcarol")])).unwrap();
            let mut messages = vec![request("carol", 18)];
            attach_salts(&mut messages, &[one]);
            assert_eq!(messages[0].salt.as_deref(), Some("AD.EXAMPLE.COMcarol"));

            let first = parse_error(&error(None, &[(18, "AD.EXAMPLE.COMalice")])).unwrap();
            let second = parse_error(&error(None, &[(18, "AD.EXAMPLE.COMbob")])).unwrap();
            let mut messages = vec![request("BOB", 18), request("carol", 18)];
            attach_salts(&mut messages, &[first, second]);
            assert_eq!(messages[0].salt.as_deref(), Some("AD.EXAMPLE.COMbob"));
            assert_eq!(messages[1].salt, None);
            assert!(messages[1].unclear && !messages[0].unclear);
        }
    }
}

pub struct Krb5Pa23Extractor;

fn values(artifact: &Artifact) -> Result<Vec<Krb5pa23>, ExtractError> {
    let mut records = BTreeSet::new();
    let mut left_out = LeftOut::default();
    for message in asreq::messages(artifact)? {
        if message.etype != 23 || message.cipher.len() != 52 {
            continue;
        }
        let (checksum, timestamp) = message.cipher.split_at(16);
        let (Ok(checksum), Ok(timestamp)) = (
            <[u8; 16]>::try_from(checksum),
            <[u8; 36]>::try_from(timestamp),
        ) else {
            continue;
        };
        if message.username.len() > 64 || message.realm.len() > 64 {
            left_out.add("Kerberos logins with a name or realm over 64 bytes");
            continue;
        }
        // Both tools split the line at `$`, which ends a computer account's
        // name. The key has no salt, so the name does not matter.
        let username = message.username.trim_end_matches('$').to_owned();
        records.insert((username, message.realm, timestamp, checksum));
    }
    left_out.report(artifact, !records.is_empty())?;
    Ok(records
        .into_iter()
        .map(|(username, realm, timestamp, checksum)| Krb5pa23 {
            username,
            realm,
            salt: String::new(),
            timestamp,
            checksum,
        })
        .collect())
}

impl Extractor for Krb5Pa23Extractor {
    fn slug(&self) -> &'static str {
        Krb5pa23::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        asreq::probe_artifact(artifact, &[23])
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let values = values(artifact)?;
        if values.is_empty() {
            return Err(ExtractError::Unsupported(
                "no Kerberos AS-REQ etype 23 pre-authentication messages".to_owned(),
            ));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
