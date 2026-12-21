//! Multipart body rendering for outbound descriptors (see `super`).

use super::UploadPart;

/// Renders multipart form data. The boundary is derived from the
/// content and verified absent from every part; on collision a
/// counter suffix is appended until the boundary is unique.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

fn sanitize_header(value: &str) -> String {
    value.chars().map(|ch| if matches!(ch, '\r' | '\n' | '"') { '_' } else { ch }).collect()
}

pub(super) fn render_multipart(fields: &[(String, String)], files: &[UploadPart]) -> (Vec<u8>, String) {
    let mut seed: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for byte in bytes {
            seed ^= u64::from(*byte);
            seed = seed.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for (name, value) in fields {
        mix(name.as_bytes());
        mix(value.as_bytes());
    }
    for part in files {
        mix(part.field_name.as_bytes());
        mix(part.file_name.as_bytes());
        mix(&part.bytes);
    }
    let mut boundary = String::new();
    let mut attempt = 0_u32;
    while attempt < 1_000 {
        let candidate = if attempt == 0 {
            format!("orion{seed:016x}")
        } else {
            format!("orion{seed:016x}x{attempt}")
        };
        let needle = candidate.as_bytes();
        let collision = fields.iter().any(|(name, value)| contains(name.as_bytes(), needle) || contains(value.as_bytes(), needle))
            || files.iter().any(|part| {
                contains(part.field_name.as_bytes(), needle)
                    || contains(part.file_name.as_bytes(), needle)
                    || contains(part.content_type.as_bytes(), needle)
                    || contains(&part.bytes, needle)
            });
        if !collision {
            boundary = candidate;
            break;
        }
        attempt += 1;
    }
    if boundary.is_empty() {
        // Hash fallback: fixed-length (21-char) candidates derived
        // per attempt, so the RFC 2046 70-character boundary limit
        // always holds. Bounded at 1000 verified attempts; the
        // final candidate is returned even if it collides, which
        // requires a body embedding every derived candidate.
        let collision_with = |candidate: &str| -> bool {
            let needle = candidate.as_bytes();
            fields.iter().any(|(name, value)| contains(name.as_bytes(), needle) || contains(value.as_bytes(), needle))
                || files.iter().any(|part| {
                    contains(part.field_name.as_bytes(), needle)
                        || contains(part.file_name.as_bytes(), needle)
                        || contains(part.content_type.as_bytes(), needle)
                        || contains(&part.bytes, needle)
                })
        };
        let mut attempt: u64 = 0;
        loop {
            let material = seed ^ attempt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let digest = orion_crypto::sha256(&material.to_le_bytes());
            let candidate = format!("orion{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]);
            if !collision_with(&candidate) || attempt >= 999 {
                boundary = candidate;
                break;
            }
            attempt += 1;
        }
    }
    let mut out: Vec<u8> = Vec::new();
    for (name, value) in fields {
        let name = sanitize_header(name);
        out.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
    }
    for part in files {
        out.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\nContent-Type: {}\r\n\r\n",
                sanitize_header(&part.field_name),
                sanitize_header(&part.file_name),
                sanitize_header(&part.content_type)
            )
            .as_bytes(),
        );
        out.extend_from_slice(&part.bytes);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (out, boundary)
}
