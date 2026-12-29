//! Dry-run regeneration drift checker and deterministic SHA-256 manifest
//! excluding `custom.rs` (zero external dependencies, zero `unsafe`).

use std::fs;
use std::path::Path;

use crate::{
    CUSTOM_FILE_NAME, DomainSpec, GenError, GeneratedFile, TemplateSet, render_domain,
    render_domain_with_templates,
};

/// One entry in a deterministic sorted regeneration manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegenManifestEntry {
    /// Generated file basename (never `custom.rs`).
    pub file_name: String,
    /// Lowercase hex SHA-256 digest of the rendered content.
    pub sha256_hex: String,
}

/// Classification of drift between expected generated output and disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegenDriftKind {
    /// Expected `@generated` file is missing on disk.
    Missing,
    /// File on disk differs byte-for-byte from the fresh deterministic render.
    Modified,
    /// Target path is a symbolic link (rejected to prevent symlink traversal).
    SymlinkRejected,
}

/// Single drifted file reported by [`check_regenerated_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegenDrift {
    /// File basename relative to `<output_dir>/<domain>/`.
    pub file_name: String,
    /// Drift classification.
    pub kind: RegenDriftKind,
}

/// Result of a dry-run regeneration check (`orion regen --check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegenCheckReport {
    /// Sorted SHA-256 manifest of all expected `@generated` files.
    pub manifest: Vec<RegenManifestEntry>,
    /// Any detected drift or symlink violations.
    pub drifts: Vec<RegenDrift>,
}

impl RegenCheckReport {
    /// Returns `true` when the on-disk generated tree matches the fresh render byte-for-byte.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.drifts.is_empty()
    }
}

/// Verifies `output_dir/<domain>/` against a fresh deterministic render without
/// writing to disk or touching `custom.rs`.
///
/// # Errors
///
/// Returns [`GenError`] on invalid domain spec or I/O read failure.
pub fn check_regenerated_dir(
    spec: &DomainSpec,
    output_dir: &Path,
    templates: Option<&TemplateSet>,
) -> Result<RegenCheckReport, GenError> {
    let files: Vec<GeneratedFile> = match templates {
        Some(tpl) => render_domain_with_templates(spec, tpl)?,
        None => render_domain(spec)?,
    };
    let domain_dir = output_dir.join(&spec.name);
    let mut manifest = Vec::new();
    let mut drifts = Vec::new();

    if let Ok(dir_meta) = fs::symlink_metadata(&domain_dir)
        && dir_meta.file_type().is_symlink()
    {
        drifts.push(RegenDrift {
            file_name: spec.name.clone(),
            kind: RegenDriftKind::SymlinkRejected,
        });
        return Ok(RegenCheckReport { manifest, drifts });
    }

    for file in files {
        if file.file_name == CUSTOM_FILE_NAME {
            continue;
        }
        let expected_hash = sha256_hex(file.content.as_bytes());
        manifest.push(RegenManifestEntry {
            file_name: String::from(file.file_name),
            sha256_hex: expected_hash.clone(),
        });
        let target = domain_dir.join(file.file_name);
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                drifts.push(RegenDrift {
                    file_name: String::from(file.file_name),
                    kind: RegenDriftKind::SymlinkRejected,
                });
            }
            Ok(_) => {
                let actual = fs::read(&target)?;
                if sha256_hex(&actual) != expected_hash {
                    drifts.push(RegenDrift {
                        file_name: String::from(file.file_name),
                        kind: RegenDriftKind::Modified,
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                drifts.push(RegenDrift {
                    file_name: String::from(file.file_name),
                    kind: RegenDriftKind::Missing,
                });
            }
            Err(err) => return Err(GenError::Io(err)),
        }
    }
    manifest.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    Ok(RegenCheckReport { manifest, drifts })
}

/// Self-contained FIPS 180-4 SHA-256 hex digest (keeps `orion-gen` zero-dependency).
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut state: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    let bit_len = u64::try_from(data.len()).unwrap_or(0).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut sched = [0_u32; 64];
        for (idx, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            sched[idx] = u32::from_be_bytes(*word);
        }
        for idx in 16..64 {
            let s0 = sched[idx - 15].rotate_right(7) ^ sched[idx - 15].rotate_right(18) ^ (sched[idx - 15] >> 3);
            let s1 = sched[idx - 2].rotate_right(17) ^ sched[idx - 2].rotate_right(19) ^ (sched[idx - 2] >> 10);
            sched[idx] = sched[idx - 16].wrapping_add(s0).wrapping_add(sched[idx - 7]).wrapping_add(s1);
        }
        let [mut v0, mut v1, mut v2, mut v3, mut v4, mut v5, mut v6, mut v7] = state;
        for idx in 0..64 {
            let s1 = v4.rotate_right(6) ^ v4.rotate_right(11) ^ v4.rotate_right(25);
            let ch = (v4 & v5) ^ ((!v4) & v6);
            let t1 = v7.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[idx]).wrapping_add(sched[idx]);
            let s0 = v0.rotate_right(2) ^ v0.rotate_right(13) ^ v0.rotate_right(22);
            let maj = (v0 & v1) ^ (v0 & v2) ^ (v1 & v2);
            let t2 = s0.wrapping_add(maj);
            v7 = v6;
            v6 = v5;
            v5 = v4;
            v4 = v3.wrapping_add(t1);
            v3 = v2;
            v2 = v1;
            v1 = v0;
            v0 = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(v0);
        state[1] = state[1].wrapping_add(v1);
        state[2] = state[2].wrapping_add(v2);
        state[3] = state[3].wrapping_add(v3);
        state[4] = state[4].wrapping_add(v4);
        state[5] = state[5].wrapping_add(v5);
        state[6] = state[6].wrapping_add(v6);
        state[7] = state[7].wrapping_add(v7);
    }

    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{RegenDriftKind, check_regenerated_dir, sha256_hex};
    use crate::{DomainSpec, generate_to_dir};

    #[test]
    fn regen_check_passes_clean_tree_ignores_custom_edits_and_flags_generated_drift() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let dir = std::env::temp_dir().join(format!("orion-regen-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let spec = DomainSpec::new("billing");
        generate_to_dir(&spec, &dir).expect("gen");

        // Hand-editing custom.rs must NOT trigger drift.
        std::fs::write(dir.join("billing/custom.rs"), "// hand edited\n").expect("edit custom");
        let clean = check_regenerated_dir(&spec, &dir, None).expect("check");
        assert!(clean.is_clean());
        assert_ne!(clean.manifest.len(), 0);

        // Modifying a @generated file triggers Modified drift without overwriting disk.
        let mod_path = dir.join("billing/mod.rs");
        std::fs::write(&mod_path, "// drifted\n").expect("drift mod.rs");
        let drifted = check_regenerated_dir(&spec, &dir, None).expect("check drift");
        assert!(!drifted.is_clean());
        assert_eq!(drifted.drifts[0].kind, RegenDriftKind::Modified);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
