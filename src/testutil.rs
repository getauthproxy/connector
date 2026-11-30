//! Test-only helpers: serialize env-var mutation across threads (cargo runs tests
//! in parallel, and `AUTHPROXY_*` env vars are process-global) and provide a
//! scratch config dir. Compiled only under `cfg(test)`.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Hold this guard for the duration of any test that reads/writes `AUTHPROXY_*`
/// env vars or the config dir, so those tests do not race each other.
pub fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn unique_tmp() -> PathBuf {
    // A per-process counter keeps names unique where /dev/urandom is absent (Windows).
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut buf = [0u8; 8];
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    let hex: String = buf.iter().map(|b| format!("{:02x}", b)).collect();
    std::env::temp_dir().join(format!("apcli-test-{}-{}-{}", std::process::id(), n, hex))
}

/// Create a scratch config dir, point `AUTHPROXY_CONNECTOR_CONFIG_DIR` at it (and clear the
/// origin-override vars so a stray one can't leak into the test), run `f`, then
/// restore the environment and delete the dir.
pub fn with_temp_config_dir<F: FnOnce(&Path)>(f: F) {
    let dir = unique_tmp();
    std::fs::create_dir_all(&dir).unwrap();

    let prev = [
        (
            "AUTHPROXY_CONNECTOR_CONFIG_DIR",
            std::env::var("AUTHPROXY_CONNECTOR_CONFIG_DIR").ok(),
        ),
        ("AUTHPROXY_AS_BASE", std::env::var("AUTHPROXY_AS_BASE").ok()),
        (
            "AUTHPROXY_API_BASE",
            std::env::var("AUTHPROXY_API_BASE").ok(),
        ),
        (
            "AUTHPROXY_RESOURCE",
            std::env::var("AUTHPROXY_RESOURCE").ok(),
        ),
        ("AUTHPROXY_ENV", std::env::var("AUTHPROXY_ENV").ok()),
    ];
    std::env::set_var("AUTHPROXY_CONNECTOR_CONFIG_DIR", &dir);
    for key in [
        "AUTHPROXY_AS_BASE",
        "AUTHPROXY_API_BASE",
        "AUTHPROXY_RESOURCE",
        "AUTHPROXY_ENV",
    ] {
        std::env::remove_var(key);
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&dir)));

    for (key, val) in prev {
        match val {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
