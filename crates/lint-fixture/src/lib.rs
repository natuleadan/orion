// Fixture intentionally violating every enforceable lint, so
// `cargo xtask lint-check` can prove the workspace table actually fires.
// Most public items trigger exactly one lint from `lints/lints.toml`;
// unavoidable companions (`ref_as_ptr`, `unnecessary_cast`,
// `extra_unused_lifetimes`, `doc_markdown`, `manual_assert`) and lints that
// cannot fire (`unsafe_code`, edition-2024 hard errors, `meta_variable_misuse`,
// offline-only or group/`allow`-level entries) are documented in the
// `EXPECTED_FIRES` / `TOLERATED_COMPANIONS` / `DOCUMENTED_EXCLUSIONS` lists
// of `crates/xtask/src/lint_check.rs`.

use std::rc::Rc;
use std::string::*;
use std::sync::Mutex;
use std::vec::{Vec};

#[allow(dead_code)]
fn quiet_helper() -> u8 {
    18
}

pub struct NoDebug {
    pub value: u8,
}

pub fn undocumented() -> u8 {
    1
}

mod inner {
    pub fn hidden() -> u8 {
        2
    }
}

pub fn unused_lifetime<'a>(value: &u8) -> u8 {
    *value
}

#[allow(dead_code, reason = "fixture must trigger allow_attributes")]
pub fn allowed_without_reason() -> u8 {
    3
}

pub fn bool_params(first: u32, native: bool) -> [u8; 4] {
    if native { first.to_ne_bytes() } else { first.to_le_bytes() }
}

pub struct TooManyBools {
    pub first: bool,
    pub second: bool,
    pub third: bool,
    pub fourth: bool,
}

#[derive(Debug, Clone)]
pub struct Copyable {
    pub value: u8,
}

pub fn clone_through_ref() -> usize {
    let shared = Rc::new(8_u8);
    let borrowed = &shared;
    let owned = borrowed.clone();
    Rc::strong_count(&owned)
}

#[allow(clippy::needless_pass_by_value, reason = "fixture isolates redundant_clone")]
pub fn redundant_string_clone(source: String) -> String {
    source.clone()
}

pub fn rc_string_len(shared: Rc<String>) -> usize {
    Rc::try_unwrap(shared).unwrap_or_else(|_| String::new()).len()
}

#[derive(Debug, Clone, Copy)]
pub enum Switch {
    On,
    Off,
}

pub fn exhaustive_without_wildcard(state: Switch) -> u8 {
    match state {
        Switch::On => 1,
        Switch::Off => 0,
    }
}

pub fn string_addition() -> String {
    String::from("orion") + "-fixture"
}

pub fn glob_import_user(value: u8) -> Result<String, FromUtf8Error> {
    String::from_utf8(vec![value])
}

#[allow(dead_code)]
pub fn allowed_plain() -> u8 {
    inner::hidden() + 15
}

pub fn debug_it(value: u8) -> u8 {
    dbg!(value)
}

pub fn not_done_yet(finish: bool) -> u8 {
    if finish { 1 } else { todo!() }
}

pub fn announce(value: u8) -> u8 {
    println!("fixture value: {value}");
    value
}

pub fn warn_about(value: u8) -> u8 {
    eprintln!("fixture warning: {value}");
    value
}

pub fn lossy_cast() -> u32 {
    0_u64 as u32
}

pub fn sign_losing_cast(value: i32) -> u32 {
    value as u32
}

pub fn any_cast(value: u64) -> u64 {
    value as u64
}

pub fn not_implemented_yet() -> u8 {
    unimplemented!()
}

pub fn map_err_drop(value: &str) -> Result<u8, String> {
    value.parse::<u8>().map_err(|_| String::from("parse failed"))
}

pub fn get_then_unwrap(values: &[u8]) -> u8 {
    values.get(1).unwrap().to_owned()
}

pub fn unwrap_inside_result(flag: bool, fallback: u8) -> Result<u8, String> {
    let inner: Result<u8, String> = if flag {
        Ok(fallback)
    } else {
        Err(String::from("empty"))
    };
    Ok(inner.unwrap())
}

#[derive(Debug, Clone, PartialEq)]
pub struct PartialOnly {
    pub value: u8,
}

pub struct Repeater {
    pub value: u8,
}

impl Repeater {
    pub fn get(&self) -> u8 {
        self.value
    }
}

pub trait Describes {
    fn describe(&self) -> &'static str;
}

#[derive(Debug, Clone, Copy)]
pub struct Speaker;

impl Describes for Speaker {
    fn describe(&self) -> &'static str {
        "speaker"
    }
}

impl Speaker {
    pub fn describe(&self) -> u8 {
        7
    }
}

pub struct MixedVisibility {
    pub visible: u8,
    hidden: u8,
}

impl MixedVisibility {
    pub fn build() -> Self {
        let built = Self { visible: 1, hidden: 2 };
        let _ = built.hidden;
        built
    }
}

pub struct EmptyBraces {}

pub enum EmptyVariantBraces {
    First {},
    Second,
}

pub fn shared_mutex(locked: Rc<Mutex<Vec<u8>>>) -> usize {
    match locked.lock() {
        Ok(guard) => guard.len(),
        Err(_) => 0,
    }
}

pub fn atomic_mutex() -> bool {
    let locked = Mutex::new(false);
    match locked.lock() {
        Ok(guard) => *guard,
        Err(_) => true,
    }
}

pub fn integer_mutex() -> u64 {
    let locked = Mutex::new(0_u64);
    match locked.lock() {
        Ok(guard) => *guard,
        Err(_) => u64::MAX,
    }
}

pub fn forget_it(value: String) {
    std::mem::forget(value);
}

pub fn lossy_float() -> f32 {
    16_777_217.0
}

pub fn unwrap_it(value: Option<u8>) -> u8 {
    value.unwrap()
}

pub fn panics_inside_result(flag: bool) -> Result<u8, String> {
    if flag {
        panic!("fixture intentional panic");
    }
    Ok(0)
}

pub fn asserts_without_message(value: u8) -> u8 {
    assert!(value < 200);
    value
}

pub fn result_without_errors_doc(value: u8) -> Result<u8, String> {
    if value == 0 {
        Err(String::from("zero"))
    } else {
        Ok(value)
    }
}

pub fn result_without_panics_doc(value: u8) -> u8 {
    assert!(value < 200, "value out of range: {value}");
    value
}

pub fn trivial_cast(value: u64) -> u64 {
    value as u64
}

/// See https://example.com/docs for the full policy.
pub fn documented_link() -> u8 {
    10
}

/// Rejects the <bad> tag in headers.
pub fn html_note() -> u8 {
    11
}

/// Calls [`MissingTarget`] directly.
pub fn explicit_link() -> u8 {
    12
}

/// Uses [`private_helper`] internally and exercises [`private_doctest`].
pub fn private_link() -> u8 {
    private_helper() + private_doctest()
}

fn private_helper() -> u8 {
    13
}

/// ```foobar
/// not rust
/// ```
pub fn bad_codeblock() -> u8 {
    14
}

/// ```rust
/// this is not valid rust %%%
/// ```
pub fn non_rust_codeblock() -> u8 {
    15
}

/// Returns [`u8`](u8) unchanged.
pub fn redundant_link(value: u8) -> u8 {
    value
}

/// Use `single` backticks with care.
pub fn backtick_note() -> u8 {
    16
}

/// ```rust
/// assert_eq!(crate::private_doctest(), 9);
/// ```
fn private_doctest() -> u8 {
    9
}

pub fn fallible_from(value: u32) -> SmallInt {
    SmallInt::from(value)
}

#[derive(Debug, Clone, Copy)]
pub struct SmallInt {
    pub value: u8,
}

impl From<u32> for SmallInt {
    fn from(value: u32) -> Self {
        if value > 255 {
            panic!("small integer overflow");
        }
        Self { value: value as u8 }
    }
}

pub fn trivial_pointer_cast(value: &u8) -> *const u8 {
    value as *const u8
}

pub fn rest_pattern(point: Point) -> u8 {
    let Point { x, y, .. } = point;
    x.wrapping_add(y)
}

#[derive(Debug, Clone, Copy)]
pub struct Point {
    pub x: u8,
    pub y: u8,
}

pub fn non_ascii() -> usize {
    let café = 3_usize;
    café + 1
}

pub fn takes_vec(values: Vec<u8>) -> usize {
    values.len()
}

