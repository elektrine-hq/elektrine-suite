fn main() {
    println!("cargo:rerun-if-env-changed=ELEKTRINED_BUILD_ID");
    println!("cargo:rerun-if-changed=BUILD_ID");

    let build_id = std::env::var("ELEKTRINED_BUILD_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("BUILD_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    if let Some(id) = build_id {
        println!("cargo:rustc-env=ELEKTRINED_BUILD_ID={id}");
    }
}
