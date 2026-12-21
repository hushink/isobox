use isobox::BoxId;
use std::collections::HashSet;

#[test]
fn generated_ids_have_canonical_format() {
    for _ in 0..200 {
        let id = BoxId::generate();
        let s = id.as_str();
        assert_eq!(s.len(), 16, "{s}");
        assert!(s.starts_with("ibx_"), "{s}");
        assert!(
            s[4..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{s}"
        );
    }
}

#[test]
fn generated_ids_are_unique() {
    let ids: HashSet<String> = (0..1000)
        .map(|_| BoxId::generate().as_str().to_string())
        .collect();
    assert_eq!(ids.len(), 1000);
}

#[test]
fn parse_accepts_canonical_id() {
    let id = BoxId::parse("ibx_0123456789ab").unwrap();
    assert_eq!(id.as_str(), "ibx_0123456789ab");
    assert_eq!(id.to_string(), "ibx_0123456789ab");
}

#[test]
fn parse_rejects_malformed_ids() {
    for bad in [
        "",
        "ibx_",
        "ibx_0123456789a",
        "ibx_0123456789abc",
        "ibx_0123456789AB",
        "ibx_0123456789ag",
        "IBX_0123456789ab",
        "ibx0123456789ab",
    ] {
        assert!(BoxId::parse(bad).is_err(), "should reject {bad:?}");
    }
}
