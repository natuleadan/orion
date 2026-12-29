//! Bounded line-oriented diff and unified diff formatter (`#![no_std]` + `alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Maximum lines per side accepted by [`diff_lines`] to bound DP memory.
pub const MAX_DIFF_LINES: usize = 2_048;

/// Single line edit operation produced by [`diff_lines`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiffOp<'a> {
    /// Line present unchanged in both inputs.
    Equal(&'a str),
    /// Line removed from the left (`old`) input.
    Delete(&'a str),
    /// Line inserted in the right (`new`) input.
    Insert(&'a str),
}

/// Computes a shortest-edit line diff between `old` and `new`.
///
/// If either input exceeds [`MAX_DIFF_LINES`], falls back cleanly to deleting
/// all `old` lines and inserting all `new` lines without excessive allocation.
#[must_use]
pub fn diff_lines<'a>(old: &'a str, new: &'a str) -> Vec<DiffOp<'a>> {
    let left: Vec<&'a str> = old.lines().collect();
    let right: Vec<&'a str> = new.lines().collect();
    if left.len() > MAX_DIFF_LINES || right.len() > MAX_DIFF_LINES {
        let mut fallback = Vec::with_capacity(left.len() + right.len());
        for line in left {
            fallback.push(DiffOp::Delete(line));
        }
        for line in right {
            fallback.push(DiffOp::Insert(line));
        }
        return fallback;
    }

    let left_len = left.len();
    let right_len = right.len();
    let cols = right_len + 1;
    let mut dp = vec![0_u32; (left_len + 1) * cols];
    for row in (0..left_len).rev() {
        for col in (0..right_len).rev() {
            dp[row * cols + col] = if left[row] == right[col] {
                dp[(row + 1) * cols + (col + 1)] + 1
            } else {
                dp[(row + 1) * cols + col].max(dp[row * cols + (col + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(left_len + right_len);
    let mut row = 0_usize;
    let mut col = 0_usize;
    while row < left_len && col < right_len {
        if left[row] == right[col] {
            ops.push(DiffOp::Equal(left[row]));
            row += 1;
            col += 1;
        } else if dp[(row + 1) * cols + col] >= dp[row * cols + (col + 1)] {
            ops.push(DiffOp::Delete(left[row]));
            row += 1;
        } else {
            ops.push(DiffOp::Insert(right[col]));
            col += 1;
        }
    }
    while row < left_len {
        ops.push(DiffOp::Delete(left[row]));
        row += 1;
    }
    while col < right_len {
        ops.push(DiffOp::Insert(right[col]));
        col += 1;
    }
    ops
}

/// Renders a unified diff (`--- old_label`, `+++ new_label`) with `context` lines
/// around each change. Returns an empty string when `old` and `new` are identical.
#[must_use]
pub fn format_unified(
    old: &str,
    new: &str,
    old_label: &str,
    new_label: &str,
    context: usize,
) -> String {
    let ops = diff_lines(old, new);
    if ops.iter().all(|op| matches!(op, DiffOp::Equal(_))) {
        return String::new();
    }
    let mut out = format!("--- {old_label}\n+++ {new_label}\n");
    let mut idx = 0_usize;
    let mut old_line = 1_usize;
    let mut new_line = 1_usize;

    while idx < ops.len() {
        if matches!(ops[idx], DiffOp::Equal(_)) {
            old_line += 1;
            new_line += 1;
            idx += 1;
            continue;
        }
        let start = idx.saturating_sub(context);
        let lead = idx - start;
        let hunk_old_start = old_line.saturating_sub(lead);
        let hunk_new_start = new_line.saturating_sub(lead);

        let mut end = idx;
        let mut trailing_eq = 0_usize;
        let double_ctx = context.saturating_mul(2);
        while end < ops.len() {
            if matches!(ops[end], DiffOp::Equal(_)) {
                trailing_eq += 1;
                if trailing_eq > double_ctx {
                    break;
                }
            } else {
                trailing_eq = 0;
            }
            end += 1;
        }
        let eq_before_end = if end < ops.len() && trailing_eq > double_ctx {
            trailing_eq - 1
        } else {
            trailing_eq
        };
        let hunk_end = if eq_before_end > context {
            end.saturating_sub(eq_before_end - context)
        } else {
            end
        };

        let mut old_count = 0_usize;
        let mut new_count = 0_usize;
        for op in &ops[start..hunk_end] {
            match op {
                DiffOp::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(_) => old_count += 1,
                DiffOp::Insert(_) => new_count += 1,
            }
        }
        let _ = writeln!(
            out,
            "@@ -{hunk_old_start},{old_count} +{hunk_new_start},{new_count} @@"
        );
        for op in &ops[start..hunk_end] {
            match op {
                DiffOp::Equal(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Delete(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Insert(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }

        for op in &ops[idx..hunk_end] {
            match op {
                DiffOp::Equal(_) => {
                    old_line += 1;
                    new_line += 1;
                }
                DiffOp::Delete(_) => old_line += 1,
                DiffOp::Insert(_) => new_line += 1,
            }
        }
        idx = hunk_end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{DiffOp, diff_lines, format_unified};

    #[test]
    fn computes_lcs_diff_and_renders_unified_hunks() {
        assert_eq!(format_unified("a\nb\n", "a\nb\n", "old", "new", 1), "");
        let ops = diff_lines("a\nb\nc\n", "a\nx\nc\n");
        assert_eq!(
            ops,
            alloc::vec![
                DiffOp::Equal("a"),
                DiffOp::Delete("b"),
                DiffOp::Insert("x"),
                DiffOp::Equal("c"),
            ]
        );
        let patch = format_unified("a\nb\nc\n", "a\nx\nc\n", "a.rs", "b.rs", 1);
        assert!(patch.contains("--- a.rs\n+++ b.rs\n"));
        assert!(patch.contains("-b\n+x\n"));

        // Regression: context = 0 must terminate cleanly and emit exact change lines.
        let zero_ctx = format_unified("a\nb\n", "b\n", "old", "new", 0);
        assert!(zero_ctx.contains("-a\n"));
        assert!(!zero_ctx.contains(" b\n"));

        // Regression: multi-hunk unified diff keeps exact trailing context.
        let multi = format_unified(
            "1\n2\n3\n4\n5\n6\n",
            "1x\n2\n3\n4\n5\n6x\n",
            "old",
            "new",
            1,
        );
        assert_eq!(multi.matches("@@ ").count(), 2);
        assert!(multi.contains("-1\n+1x\n 2\n"));
        assert!(multi.contains(" 5\n-6\n+6x\n"));
    }
}
