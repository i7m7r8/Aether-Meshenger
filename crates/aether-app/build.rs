//! Build script: compile the Slint UI (`ui/app.slint`).

fn main() {
    // slint-build honours SLINT_COMPILER_DENY_WARNINGS (any value:
    // non-info Slint diagnostics become compile errors; CI sets it
    // globally, see .github/workflows/rust-ci.yml) but does not emit
    // rerun-if-env-changed for it. Without this line a cached build
    // script output would silently skip the deny-warnings check
    // when the variable toggles or CI restores a warm target cache.
    println!("cargo:rerun-if-env-changed=SLINT_COMPILER_DENY_WARNINGS");
    // Diag stamp embeds the CI commit (option_env in lib.rs);
    // without this a warm cache would keep a stale SHA.
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-env-changed=AETHER_GIT_SHA");
    // The TalkBack bridge walks the accessible tree through
    // `ElementHandle`, whose descendant traversal needs Slint
    // debug info in the generated code. Android (any profile)
    // and host debug builds (the snapshot integration test)
    // only: desktop release already exposes the tree through
    // AccessKit and does not pay the size/id-exposure cost.
    let target = std::env::var("TARGET").unwrap_or_default();
    let profile = std::env::var("PROFILE").unwrap_or_default();
    let config = slint_build::CompilerConfiguration::new()
        .with_debug_info(target.contains("android") || profile == "debug");
    slint_build::compile_with_config("ui/app.slint", config).expect("failed to compile Slint UI");
}
