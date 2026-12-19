//! Build script: compile the Slint UI (`ui/app.slint`).

fn main() {
    slint_build::compile("ui/app.slint").expect("failed to compile Slint UI");
}
