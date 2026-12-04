//! Key generation keeps its output: init writes fresh 32-byte seeds as 64 lower-case hex characters and a newline, and two inits never
//! write the same key.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(unix)]
#[test]
fn two_inits_write_different_keys_in_the_same_format() {
    let base = std::env::temp_dir().join(format!("platinum-keygen-{}", std::process::id()));
    let (a, b) = (base.join("a"), base.join("b"));
    entropa_platinum::init(&a).unwrap();
    entropa_platinum::init(&b).unwrap();
    let keys = |d: &std::path::Path| {
        let mut v: Vec<(String, String)> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "key"))
            .map(|p| {
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read_to_string(&p).unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    };
    let (ka, kb) = (keys(&a), keys(&b));
    let _ = std::fs::remove_dir_all(&base);
    assert!(!ka.is_empty(), "init wrote no key file");
    assert_eq!(ka.len(), kb.len());
    for (_, k) in ka.iter().chain(kb.iter()) {
        assert_eq!(k.len(), 65, "64 hex characters and a newline");
        assert!(k[..64]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    }
    for ((na, a), (nb, b)) in ka.iter().zip(kb.iter()) {
        assert_eq!(na, nb);
        assert_ne!(a, b, "two inits gave the same {na}");
    }
}
