fn is_safe_build_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn main() {
    println!("cargo:rerun-if-env-changed=ELEKTRINED_BUILD_ID");
    println!("cargo:rerun-if-changed=BUILD_ID");

    let build_id = std::env::var("ELEKTRINED_BUILD_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| is_safe_build_id(s))
        .or_else(|| {
            std::fs::read_to_string("BUILD_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| is_safe_build_id(s))
        });

    if let Some(id) = build_id {
        println!("cargo:rustc-env=ELEKTRINED_BUILD_ID={id}");
    }
}
