//! Single-sweep collection of response-head fields from `extra` headers.

use std::collections::BTreeMap;

/// Fields of `extra` collected in one sweep before rendering a head.
pub(super) struct HeadFields<'a> {
    pub(super) content_type: Option<&'a str>,
    pub(super) explicit_len: Option<usize>,
    pub(super) len304: Option<&'a str>,
    pub(super) date_present: bool,
    pub(super) omit_mask: u8,
    pub(super) defaults_mask: u64,
    pub(super) defaults_overflow: bool,
}

/// Collects every `extra` fact the head writer and the write path need in a
/// single pass: first content-type, first explicit content-length (raw for
/// the 304 branch, parsed for the write path), date presence, and which
/// default security headers `extra` already carries (bitmask over at most
/// 64 defaults; beyond that the writer falls back to per-header lookup).
pub(super) fn sweep_extra<'a>(extra: &'a BTreeMap<String, String>, defaults: &[(&str, &str)]) -> HeadFields<'a> {
    let mut fields = HeadFields {
        content_type: None,
        explicit_len: None,
        len304: None,
        date_present: false,
        omit_mask: 0,
        defaults_mask: 0,
        defaults_overflow: defaults.len() > 64,
    };
    for (name, value) in extra {
        if fields.content_type.is_none() && name.eq_ignore_ascii_case("content-type") {
            fields.content_type = Some(value.as_str());
        }
        if fields.len304.is_none() && name.eq_ignore_ascii_case("content-length") {
            fields.len304 = Some(value.as_str());
            let trimmed = value.trim();
            fields.explicit_len = (!trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| trimmed.parse::<usize>().ok())
                .flatten();
        }
        if !fields.date_present && name.eq_ignore_ascii_case("date") {
            fields.date_present = true;
        }
        if !fields.defaults_overflow {
            for (index, (default_name, _)) in defaults.iter().enumerate() {
                if name.eq_ignore_ascii_case(default_name) {
                    fields.defaults_mask |= 1_u64 << index;
                }
            }
        }
    }
    fields
}

