//! Form-url-encoded array folding and total value cap contracts.

#![allow(missing_docs, reason = "integration test")]

use orion_transport_rest::{
    DuplicateParamPolicy, MAX_FORM_VALUES, RestError, parse_form_urlencoded,
};

#[test]
fn form_array_folding_and_value_cap() {
    let folded = parse_form_urlencoded("ids[]=1&ids[]=2&ids=3", DuplicateParamPolicy::Collect)
        .expect("array suffix folds onto base key");
    assert_eq!(
        folded.get("ids").map(Vec::as_slice),
        Some(&[String::from("1"), String::from("2"), String::from("3")][..])
    );
    assert_eq!(
        parse_form_urlencoded("ids[]=1&ids=2", DuplicateParamPolicy::Reject),
        Err(RestError::BadRequest("duplicate form parameter rejected")),
        "folded array key counts as duplicate under strict policy"
    );
    assert_eq!(
        parse_form_urlencoded("[]=1", DuplicateParamPolicy::Collect),
        Err(RestError::BadRequest("invalid form parameter")),
        "empty array base key rejects"
    );
    assert_eq!(
        parse_form_urlencoded("=1", DuplicateParamPolicy::Collect),
        Err(RestError::BadRequest("invalid form parameter")),
        "bare empty key rejects"
    );
    let at_cap = (0..MAX_FORM_VALUES).map(|index| format!("k{index}=v")).collect::<Vec<_>>().join("&");
    assert_eq!(
        parse_form_urlencoded(&at_cap, DuplicateParamPolicy::Collect).expect("at cap parses").len(),
        MAX_FORM_VALUES,
        "exactly MAX_FORM_VALUES values accepted"
    );
    let over_cap = (0..=MAX_FORM_VALUES).map(|index| format!("k{index}=v")).collect::<Vec<_>>().join("&");
    assert_eq!(
        parse_form_urlencoded(&over_cap, DuplicateParamPolicy::Collect),
        Err(RestError::BadRequest("too many form parameters")),
        "one value over the cap rejects"
    );
}

#[test]
fn form_array_folding_happens_after_percent_decoding() {
    let folded = parse_form_urlencoded("ids%5B%5D=1&ids=2", DuplicateParamPolicy::Collect)
        .expect("percent-encoded brackets fold after decoding");
    assert_eq!(
        folded.get("ids").map(Vec::as_slice),
        Some(&[String::from("1"), String::from("2")][..])
    );
    assert_eq!(
        parse_form_urlencoded("ids%5B%5D=1&ids=2", DuplicateParamPolicy::Reject),
        Err(RestError::BadRequest("duplicate form parameter rejected")),
        "percent-encoded brackets count as duplicates under strict policy"
    );
    assert_eq!(
        parse_form_urlencoded("ids=1&ids[]=2", DuplicateParamPolicy::Reject),
        Err(RestError::BadRequest("duplicate form parameter rejected")),
        "reverse order folded key also counts as duplicate"
    );
}
