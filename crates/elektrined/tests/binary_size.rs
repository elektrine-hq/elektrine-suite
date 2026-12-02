use elektrined::time::format_unix_http_date;
use std::path::PathBuf;

const MAX_RELEASE_BINARY_BYTES: u64 = 5 * 1024 * 1024;

#[test]
fn release_binary_under_five_mib() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let binary = workspace_root
        .join("target")
        .join("shunt")
        .join("elektrined");

    if binary.exists() {
        let size = std::fs::metadata(&binary).expect("read metadata").len();
        assert!(
            size <= MAX_RELEASE_BINARY_BYTES,
            "binary size {size} exceeds {MAX_RELEASE_BINARY_BYTES}"
        );
    }
}

#[test]
fn http_date_formatting() {
    assert_eq!(format_unix_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(
        format_unix_http_date(784_111_777),
        "Sun, 06 Nov 1994 08:49:37 GMT"
    );
}
