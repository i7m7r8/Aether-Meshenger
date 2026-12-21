#!/usr/bin/env python3
"""Fixture tests for check_ui_wiring.py (slice11).

Builds tiny fake roots: a minimal AppWindow plus Rust
handlers, then breaks one wiring rule at a time.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check_ui_wiring.py"

CLEAN_SLINT = """
export component AppWindow inherits Window {
    in-out property <string> title-text: "";
    in-out property <string> rust-read: "";
    callback send-message(string);
    callback rust-invoked();
    VerticalLayout {
        Text { text: title-text; }
        Rectangle {
            TouchArea { clicked => { root.send-message("hi"); } }
        }
    }
}
"""

CLEAN_RUST = """
fn wire(app: &AppWindow) {
    app.on_send_message(|_| {});
    app.on_rust_invoked(|| {});
    let _ = app.get_rust_read();
    app.invoke_rust_invoked();
}
"""


def make_root(slint=CLEAN_SLINT, rust=CLEAN_RUST, with_ui=True):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    if with_ui:
        ui = root / "crates/aether-app/ui"
        ui.mkdir(parents=True)
        (ui / "app.slint").write_text(slint)
        src = root / "crates/aether-app/src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text(rust)
    return tmp, root


def run(root):
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root)],
        capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def test_clean_tree_exits_zero():
    tmp, root = make_root()
    code, out, err = run(root)
    assert code == 0, (out, err)
    tmp.cleanup()


def test_dead_property_fails():
    slint = CLEAN_SLINT.replace(
        "callback send-message",
        "in-out property <string> never-read: \"\";\n"
        "    callback send-message")
    rust = CLEAN_RUST + "\nfn f(app: &AppWindow) { app.set_never_read(x); }\n"
    tmp, root = make_root(slint, rust)
    code, _, err = run(root)
    assert code == 1 and "never-read" in err, err
    tmp.cleanup()


def test_write_only_property_is_dead():
    slint = CLEAN_SLINT.replace(
        "Text { text: title-text; }",
        "Text { text: title-text; }\n"
        "        Rectangle { TouchArea { clicked => { "
        "rust-read = \"x\"; } } }")
    rust = CLEAN_RUST.replace("let _ = app.get_rust_read();", "")
    tmp, root = make_root(slint, rust)
    code, _, err = run(root)
    assert code == 1 and "rust-read" in err, err
    tmp.cleanup()


def test_uninvoked_callback_fails():
    slint = CLEAN_SLINT.replace(
        "callback rust-invoked();",
        "callback rust-invoked();\n    callback nobody-calls();")
    rust = CLEAN_RUST + "\nfn g(app: &AppWindow) { app.on_nobody_calls(|| {}); }\n"
    tmp, root = make_root(slint, rust)
    code, _, err = run(root)
    assert code == 1 and "nobody-calls" in err, err
    tmp.cleanup()


def test_missing_handler_fails():
    rust = CLEAN_RUST.replace("app.on_send_message(|_| {});", "")
    tmp, root = make_root(rust=rust)
    code, _, err = run(root)
    assert code == 1 and "send-message" in err, err
    tmp.cleanup()


def test_dead_component_fails():
    slint = CLEAN_SLINT + "\ncomponent OrphanChip inherits Rectangle { }\n"
    tmp, root = make_root(slint)
    code, _, err = run(root)
    assert code == 1 and "OrphanChip" in err, err
    tmp.cleanup()


def test_handler_in_rust_comment_or_string_does_not_count():
    # Commented-out / quoted handler registrations are not
    # wiring: each must still report the missing handler.
    for rust in (
        "// app.on_send_message(|_| {});\n"
        "fn wire(app: &AppWindow) { app.on_rust_invoked(|| {});"
        " let _ = app.get_rust_read(); app.invoke_rust_invoked(); }\n",
        "/* app.on_send_message(|_| {}); */\n"
        "fn wire(app: &AppWindow) { app.on_rust_invoked(|| {});"
        " let _ = app.get_rust_read(); app.invoke_rust_invoked(); }\n",
        'fn wire(app: &AppWindow) { let _s = "app.on_send_message(";\n'
        " app.on_rust_invoked(|| {}); let _ = app.get_rust_read();"
        " app.invoke_rust_invoked(); }\n",
        'fn wire(app: &AppWindow) { let _s = r#"app.on_send_message("#;\n'
        " app.on_rust_invoked(|| {}); let _ = app.get_rust_read();"
        " app.invoke_rust_invoked(); }\n",
    ):
        tmp, root = make_root(rust=rust)
        code, _, err = run(root)
        assert code == 1 and "send-message" in err, (rust, err)
        tmp.cleanup()


def test_dead_component_without_inherits_fails():
    # `component Foo { }` must not count its own declaration
    # brace as an instantiation.
    slint = CLEAN_SLINT + "\ncomponent OrphanChip { }\n"
    tmp, root = make_root(slint)
    code, _, err = run(root)
    assert code == 1 and "OrphanChip" in err, err
    tmp.cleanup()


def test_rust_literals_do_not_eat_real_handlers():
    # A '"' char literal, a lifetime and a raw string before
    # the real registrations must not blank them out.
    rust = ("fn wire<'a>(app: &AppWindow, _x: &'a str) {\n"
            "    let _q = '\"'; let _s = r#\"// not a comment\"#;\n"
            + CLEAN_RUST.split("{", 1)[1])
    tmp, root = make_root(rust=rust)
    code, out, err = run(root)
    assert code == 0, (out, err)
    tmp.cleanup()


def test_fixture_root_without_ui_skips():
    tmp, root = make_root(with_ui=False)
    code, out, _ = run(root)
    assert code == 0 and "skipped" in out, out
    tmp.cleanup()


def test_resolve_back_without_default_connection_fails():
    slint = CLEAN_SLINT.replace(
        "callback rust-invoked();",
        "callback rust-invoked();\n"
        "    callback resolve-back(bool) -> string;\n"
        "    function go() -> string { return root.resolve-back(true); }")
    rust = CLEAN_RUST + "\nfn h(app: &AppWindow) { app.on_resolve_back(|_| x); }\n"
    tmp, root = make_root(slint, rust)
    code, _, err = run(root)
    assert code == 1 and "resolve-back" in err, err
    tmp.cleanup()


def test_resolve_back_with_default_connection_passes():
    codes = ("dismiss-exit-confirm", "show-exit-confirm",
             "close-modal", "clear-search", "close-pending",
             "clear-selection", "close-conversation",
             "settings-section", "page-to-chats")
    body = " ".join(f'if (rb) {{ return "{c}"; }}' for c in codes)
    slint = CLEAN_SLINT.replace(
        "callback rust-invoked();",
        "callback rust-invoked();\n"
        "    callback resolve-back(bool) -> string;\n"
        f"    resolve-back(rb) => {{ {body} return \"show-exit-confirm\"; }}\n"
        "    function go() -> string { return root.resolve-back(true); }")
    rust = CLEAN_RUST + "\nfn h(app: &AppWindow) { app.on_resolve_back(|_| x); }\n"
    tmp, root = make_root(slint, rust)
    code, out, err = run(root)
    assert code == 0, (out, err)
    tmp.cleanup()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"{len(tests)}/{len(tests)} pass")
