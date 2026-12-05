// TUNABLE PARAMETERS
// Interpreter queried for its installation directory (same variable PyO3 uses for the engine host).
const PYTHON_ENV: &str = "PYO3_PYTHON";
// Set by `cargo xtask bundle`: an installed app finds its Python next to itself, so no build folder is compiled in.
const BUNDLE_BUILD_ENV: &str = "ICEBERG_BUNDLE_BUILD";

// Records where the Python runtime lives, so the UI can put it on the engine host's PATH at spawn time
// (Windows loads python3X.dll before the host's main() runs). Empty when no interpreter is found; the
// UI then relies on ICEBERG_PYTHON_HOME or the system PATH.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed={PYTHON_ENV}");
    println!("cargo:rerun-if-env-changed={BUNDLE_BUILD_ENV}");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os(BUNDLE_BUILD_ENV).is_some() {
        println!("cargo:rustc-env=ICEBERG_BUILD_PYTHON_HOME=");
        return;
    }
    let python = std::env::var(PYTHON_ENV).unwrap_or_else(|_| if cfg!(windows) { "python".into() } else { "python3".into() });
    let home = Command::new(&python)
        .args(["-c", "import sys; print(sys.base_prefix)"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    println!("cargo:rustc-env=ICEBERG_BUILD_PYTHON_HOME={home}");
}
