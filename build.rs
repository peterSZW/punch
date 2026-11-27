use std::path::Path;
use std::process::Command;

fn main() {
    stamp_build_time();
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");
    println!("cargo:rerun-if-env-changed=PUNCH_OPENSSL_STATIC");
    let static_link = std::env::var("PUNCH_OPENSSL_STATIC").ok().as_deref() == Some("1");
    if let Some(dir) = env_lib_dir() {
        emit(&dir, static_link);
        return;
    }
    if let Some(dir) = pkg_config_lib_dir() {
        emit(&dir, static_link);
        return;
    }
    for dir in [
        "/opt/local/libexec/openssl3/lib",
        "/opt/homebrew/opt/openssl@3/lib",
        "/usr/local/opt/openssl@3/lib",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib64",
        "/usr/lib",
    ] {
        if lib_exists(dir) {
            emit(dir, static_link);
            return;
        }
    }
    println!("cargo:rustc-link-lib=ssl");
    println!("cargo:rustc-link-lib=crypto");
}

fn stamp_build_time() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=PUNCH_BUILD_TIME");
    let stamp = std::env::var("PUNCH_BUILD_TIME").unwrap_or_else(|_| cst_now());
    println!("cargo:rustc-env=PUNCH_BUILD_TIME={stamp}");
}

fn cst_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        + 8 * 3600;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} +0800")
}

/// Days since the Unix epoch to a civil date. Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

fn env_lib_dir() -> Option<String> {
    if let Ok(dir) = std::env::var("OPENSSL_LIB_DIR") {
        if lib_exists(&dir) {
            return Some(dir);
        }
    }
    if let Ok(dir) = std::env::var("OPENSSL_DIR") {
        let lib = Path::new(&dir).join("lib");
        if lib_exists(lib.to_str()?) {
            return Some(lib.to_string_lossy().into_owned());
        }
    }
    None
}

fn pkg_config_lib_dir() -> Option<String> {
    let output = Command::new("pkg-config")
        .args(["--libs", "openssl"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    for tok in text.split_whitespace() {
        if let Some(dir) = tok.strip_prefix("-L") {
            if lib_exists(dir) {
                return Some(dir.to_string());
            }
        }
    }
    None
}

fn lib_exists(dir: &str) -> bool {
    let base = Path::new(dir);
    [
        "libssl.dylib",
        "libssl.3.dylib",
        "libssl.so",
        "libssl.so.3",
        "libssl.a",
    ]
    .iter()
    .any(|name| base.join(name).exists())
}

fn emit(dir: &str, static_link: bool) {
    println!("cargo:rustc-link-search=native={dir}");
    if static_link {
        println!("cargo:rustc-link-lib=static=ssl");
        println!("cargo:rustc-link-lib=static=crypto");
        let target = std::env::var("TARGET").unwrap_or_default();
        if target.contains("linux") {
            println!("cargo:rustc-link-lib=z");
            println!("cargo:rustc-link-lib=dl");
            println!("cargo:rustc-link-lib=pthread");
        } else if target.contains("windows") {
            println!("cargo:rustc-link-lib=dylib=ws2_32");
            println!("cargo:rustc-link-lib=dylib=gdi32");
            println!("cargo:rustc-link-lib=dylib=crypt32");
            println!("cargo:rustc-link-lib=dylib=bcrypt");
            println!("cargo:rustc-link-lib=dylib=user32");
            println!("cargo:rustc-link-lib=dylib=advapi32");
        } else if target.contains("apple") {
            println!("cargo:rustc-link-lib=z");
        }
        return;
    }
    println!("cargo:rustc-link-lib=ssl");
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rustc-link-arg-bins=-Wl,-rpath,{dir}");
    println!("cargo:rustc-link-arg-tests=-Wl,-rpath,{dir}");
}
