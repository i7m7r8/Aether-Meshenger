//! Build script: compile the Slint UI (`ui/app.slint`).

fn main() {
    // slint-build honours SLINT_COMPILER_DENY_WARNINGS (any value:
    // non-info Slint diagnostics become compile errors; CI sets it
    // globally, see .github/workflows/rust-ci.yml) but does not emit
    // rerun-if-env-changed for it. Without this line a cached build
    // script output would silently skip the deny-warnings check
    // when the variable toggles or CI restores a warm target cache.
    println!("cargo:rerun-if-env-changed=SLINT_COMPILER_DENY_WARNINGS");
    slint_build::compile("ui/app.slint").expect("failed to compile Slint UI");
}
