//! `authproxy-connector update` (AuthProxy ADR-071 §5): update this connector. The same module as the `authproxy`
//! CLI's (`getauthproxy/cli`, `src/update.rs`), which also updates the connector it finds on `PATH`; keep them in step.
//!
//! - **How it was installed** decides how to update, from the resolved path of the binary ([`detect_method`]):
//!   Homebrew (a `Cellar` path) and cargo (`$CARGO_HOME/bin`) run their own command as a child process, printed
//!   first; the container image and system paths are never touched (the command to run is printed instead);
//!   anything else (the installer scripts, a copied release binary) updates itself.
//! - **Self-update:** the raw release binary (`<bin>-<target>[.exe]`) and `SHA256SUMS` from the GitHub release, over
//!   HTTPS only, redirects limited to GitHub's hosts; the SHA-256 must match; the new binary must run and print the
//!   expected `--version`; then an atomic rename over the old one (Windows: the running `.exe` is renamed aside
//!   first). An unwritable directory is never escalated: the command is printed instead.
//! - **Which version:** `https://github.com/<repo>/releases/latest` answers a redirect to `/releases/tag/vX.Y.Z`; its
//!   `Location` names the version, without `api.github.com` and its anonymous rate limit.
//! - The connector is updated with this code too (not with `authproxy-connector update`), so connectors from before
//!   that command (0.1 → 0.3) are covered.
//!
//! Every side effect goes through [`UpdateDeps`], so the flow is tested without network, processes or prompts; the
//! file swap runs on real files in a temp dir.

use crate::httpcore::{header_of, HttpRequest, TransportFn};
use crate::json::Json;
use crate::tls::BytesResponse;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// A released program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tool {
    pub bin: &'static str,
    pub repo: &'static str,
    pub crate_name: &'static str,
    pub formula: &'static str,
}

pub const CLI: Tool = Tool {
    bin: "authproxy",
    repo: "getauthproxy/cli",
    crate_name: "authproxy",
    formula: "authproxy",
};

pub const CONNECTOR: Tool = Tool {
    bin: "authproxy-connector",
    repo: "getauthproxy/connector",
    crate_name: "authproxy-connector",
    formula: "authproxy-connector",
};

/// Largest binary we download (the real ones are a few MB).
pub const MAX_BINARY_BYTES: usize = 64 * 1024 * 1024;
const MAX_SUMS_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 5;
/// The only hosts a download may touch: the release page and GitHub's asset storage.
const ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// `MAJOR.MINOR.PATCH`.
pub type Version = (u32, u32, u32);

/// Strict `MAJOR.MINOR.PATCH`, each 0–9999, no leading zero, no prefix or suffix (ADR-071 §3.4).
pub fn parse_version(s: &str) -> Option<Version> {
    let mut parts = s.split('.');
    let mut next = || -> Option<u32> {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        p.parse().ok()
    };
    let v = (next()?, next()?, next()?);
    if parts.next().is_some() {
        return None;
    }
    Some(v)
}

pub fn fmt_version(v: Version) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

/// The version in a `--version` line: `authproxy 0.5.0`, `authproxy-connector 0.3.0 (linux-x64)`.
pub fn version_from_output(output: &str, bin: &str) -> Option<Version> {
    let line = output.lines().next()?.trim();
    let mut words = line.split_whitespace();
    if words.next()? != bin {
        return None;
    }
    parse_version(words.next()?)
}

/// How a binary was installed, which decides how it is updated (ADR-071 §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    /// The connector's container image (`AUTHPROXY_INSTALL_METHOD=container`): pull the new image.
    Container,
    /// A Homebrew Cellar: `brew upgrade getauthproxy/tap/<formula>`.
    Homebrew,
    /// `$CARGO_HOME/bin`: `cargo install --git … --force`.
    Cargo,
    /// A system or package-manager path: never touched.
    System,
    /// The installer scripts' directory or a copied binary: self-update.
    Unmanaged,
}

impl Method {
    pub fn as_str(&self) -> &'static str {
        match self {
            Method::Container => "container",
            Method::Homebrew => "homebrew",
            Method::Cargo => "cargo",
            Method::System => "system",
            Method::Unmanaged => "self-update",
        }
    }
}

/// `exe` is the binary's RESOLVED path (symlinks followed: Homebrew's `bin/` entries point into the Cellar).
pub fn detect_method(exe: &Path, env: &dyn Fn(&str) -> Option<String>) -> Method {
    if env("AUTHPROXY_INSTALL_METHOD").as_deref() == Some("container") {
        return Method::Container;
    }
    if exe
        .components()
        .any(|c| c.as_os_str().to_str() == Some("Cellar"))
    {
        return Method::Homebrew;
    }
    let cargo_bin = env("CARGO_HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join("bin"))
        .or_else(|| home_dir(env).map(|h| h.join(".cargo").join("bin")));
    if let (Some(dir), Some(parent)) = (cargo_bin, exe.parent()) {
        if same_dir(parent, &dir) {
            return Method::Cargo;
        }
    }
    let lossy = exe.to_string_lossy();
    let unix_system = [
        "/usr/bin/",
        "/bin/",
        "/usr/sbin/",
        "/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/nix/store/",
        "/snap/",
    ];
    if unix_system.iter().any(|p| lossy.starts_with(p)) {
        return Method::System;
    }
    let lower = lossy.to_ascii_lowercase().replace('/', "\\");
    if lower.contains(":\\program files\\") || lower.contains(":\\program files (x86)\\") {
        return Method::System;
    }
    Method::Unmanaged
}

fn home_dir(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    env("HOME")
        .or_else(|| env("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon(a) == canon(b)
}

/// The release target this binary updates to: the same mapping as the installers (Linux is always the static musl
/// build). `rosetta` = an x86_64 macOS process translated on Apple silicon, which gets the native build like
/// `install.sh` gives it.
pub fn target_triple(rosetta: bool) -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-musl"),
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        ("macos", "x86_64") if rosetta => Some("aarch64-apple-darwin"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("windows", "x86_64") => Some("x86_64-pc-windows-msvc"),
        _ => None,
    }
}

/// The raw binary's name in a release: `authproxy-x86_64-unknown-linux-musl`, `authproxy-x86_64-pc-windows-msvc.exe`.
pub fn asset_name(tool: &Tool, target: &str) -> String {
    if target.contains("windows") {
        format!("{}-{target}.exe", tool.bin)
    } else {
        format!("{}-{target}", tool.bin)
    }
}

/// The expected SHA-256 (lowercase hex) of `name` in a `SHA256SUMS` file (`<hex>  <name>`, optional `*`).
pub fn sha256_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        let hex = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        if parts.next().is_some() || file != name {
            return None;
        }
        (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hex.to_ascii_lowercase())
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The side effects `update` needs; `main` passes the real ones, tests their own.
pub struct UpdateDeps<'a> {
    /// A text request whose redirects are NOT followed (the `releases/latest` lookup reads `Location`).
    pub get: &'a TransportFn<'a>,
    /// A byte request, at most this many body bytes, redirects not followed.
    pub fetch: &'a dyn Fn(&HttpRequest, usize) -> io::Result<BytesResponse>,
    pub out: &'a dyn Fn(&str),
    pub err: &'a dyn Fn(&str),
    /// Ask on stderr, read a line from stdin (only when `interactive`).
    pub prompt: &'a dyn Fn(&str) -> Option<String>,
    pub interactive: bool,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    /// The program running `update`, and the one it updates too when it finds it on `PATH`.
    pub this: Tool,
    pub companion: Option<Tool>,
    /// This binary's path as the OS reports it (not yet resolved).
    pub current_exe: Option<PathBuf>,
    /// This binary's version.
    pub cli_version: &'a str,
    /// A program on `PATH` (absolute entries only).
    pub find_program: &'a dyn Fn(&str) -> Option<PathBuf>,
    /// Run a program with this terminal's stdio; its exit code.
    pub run: &'a dyn Fn(&Path, &[String]) -> io::Result<i32>,
    /// `<path> --version`, parsed for this tool (bounded in time by the real implementation).
    pub version_of: &'a dyn Fn(&Path, &Tool) -> Option<Version>,
    /// The release target to download (`target_triple`).
    pub target: Option<&'a str>,
}

/// What to do for one binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    UpToDate,
    /// The binary is newer than the latest release (a dev build): nothing to do.
    Ahead,
    SelfUpdate,
    /// Run this program with these arguments (brew, cargo).
    Run(String, Vec<String>),
    /// Nothing we may do; this is what the user should run.
    Manual(String),
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub tool: Tool,
    /// The path as found (`PATH` entry or `current_exe`), and resolved.
    pub path: PathBuf,
    pub resolved: PathBuf,
    pub current: Version,
    pub latest: Version,
    pub method: Method,
    pub action: Action,
}

impl Plan {
    pub fn needs_update(&self) -> bool {
        !matches!(self.action, Action::UpToDate | Action::Ahead)
    }

    /// One line: `authproxy 0.5.0 → 0.6.0 (self-update in /home/me/.local/bin)`.
    pub fn describe(&self) -> String {
        let name = self.tool.bin;
        let (cur, latest) = (fmt_version(self.current), fmt_version(self.latest));
        match &self.action {
            Action::UpToDate => format!("{name} {cur} is up to date."),
            Action::Ahead => format!("{name} {cur} is newer than the latest release ({latest})."),
            Action::SelfUpdate => {
                let dir = self
                    .resolved
                    .parent()
                    .map(|d| d.display().to_string())
                    .unwrap_or_default();
                format!("{name} {cur} → {latest} (self-update in {dir})")
            }
            Action::Run(program, args) => {
                format!(
                    "{name} {cur} → {latest} (runs: {})",
                    command_line(program, args)
                )
            }
            Action::Manual(how) => format!("{name} {cur} → {latest}: {how}"),
        }
    }
}

fn command_line(program: &str, args: &[String]) -> String {
    std::iter::once(program.to_string())
        .chain(args.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The update command for a tool installed with `method`, as a program and its arguments.
pub fn managed_command(
    tool: &Tool,
    method: &Method,
    latest: Version,
) -> Option<(String, Vec<String>)> {
    match method {
        Method::Homebrew => Some((
            "brew".into(),
            vec![
                "upgrade".into(),
                format!("getauthproxy/tap/{}", tool.formula),
            ],
        )),
        Method::Cargo => Some((
            "cargo".into(),
            vec![
                "install".into(),
                "--locked".into(),
                "--force".into(),
                "--git".into(),
                format!("https://github.com/{}", tool.repo),
                "--tag".into(),
                format!("v{}", fmt_version(latest)),
                tool.crate_name.into(),
            ],
        )),
        _ => None,
    }
}

/// The message for an install we must not touch.
pub fn manual_instructions(tool: &Tool, method: &Method, latest: Version) -> String {
    match method {
        Method::Container => format!(
            "pull the new image (docker pull ghcr.io/getauthproxy/connector:{}) and recreate the container",
            fmt_version(latest)
        ),
        Method::System => format!(
            "installed by a package manager or an administrator: update it there, or see https://github.com/{}/releases",
            tool.repo
        ),
        _ => format!(
            "update it by hand from https://github.com/{}/releases/tag/v{}",
            tool.repo,
            fmt_version(latest)
        ),
    }
}

/// The plan for one binary.
pub fn plan_for(
    tool: Tool,
    path: PathBuf,
    current: Version,
    latest: Version,
    deps: &UpdateDeps,
) -> Plan {
    let resolved = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    let method = detect_method(&resolved, deps.env);
    let action = if current == latest {
        Action::UpToDate
    } else if current > latest {
        Action::Ahead
    } else {
        match &method {
            Method::Unmanaged if deps.target.is_some() => Action::SelfUpdate,
            Method::Unmanaged => Action::Manual(manual_instructions(&tool, &method, latest)),
            Method::Homebrew | Method::Cargo => {
                let (program, args) = managed_command(&tool, &method, latest)
                    .expect("managed methods have a command");
                Action::Run(program, args)
            }
            Method::Container | Method::System => {
                Action::Manual(manual_instructions(&tool, &method, latest))
            }
        }
    };
    Plan {
        tool,
        path,
        resolved,
        current,
        latest,
        method,
        action,
    }
}

fn ua() -> String {
    crate::config::user_agent()
}

/// The latest release's version, from the `releases/latest` redirect.
pub fn latest_release(tool: &Tool, deps: &UpdateDeps) -> Result<Version, String> {
    let url = format!("https://github.com/{}/releases/latest", tool.repo);
    let req = HttpRequest {
        url: url.clone(),
        method: "GET".into(),
        headers: vec![("User-Agent".into(), ua())],
        body: None,
    };
    let res = (deps.get)(&req).map_err(|e| format!("could not reach GitHub ({url}): {e}"))?;
    if !(300..400).contains(&res.status) {
        return Err(format!(
            "unexpected answer from {url} (HTTP {}): no release found",
            res.status
        ));
    }
    let location = res
        .header("location")
        .ok_or_else(|| format!("{url} answered without a Location"))?;
    let path = format!("/{}/releases/tag/v", tool.repo);
    let tag = location
        .strip_prefix("https://github.com")
        .unwrap_or(location)
        .strip_prefix(&path)
        .ok_or_else(|| format!("{url} redirected somewhere unexpected"))?;
    parse_version(tag).ok_or_else(|| format!("{url} named a version that isn't X.Y.Z"))
}

/// `https://<allowed host>/…` only.
fn allowed_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    ALLOWED_HOSTS.contains(&host)
}

/// A URL for an error message: `https://<host>/…` with the host only when it is plain DNS characters, never the raw
/// value a server sent (ADR-040 §6.7: no server strings printed as they are).
pub fn display_url(url: &str) -> String {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or("");
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let plain = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if plain {
        format!("https://{host}/…")
    } else {
        "an unexpected address".into()
    }
}

/// GET a release asset: HTTPS only, at most [`MAX_REDIRECTS`] redirects, each to an allowed host.
pub fn download(url: &str, max: usize, deps: &UpdateDeps) -> Result<Vec<u8>, String> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        if !allowed_url(&url) {
            return Err(format!(
                "refusing to download from {}: not a GitHub release URL",
                display_url(&url)
            ));
        }
        let req = HttpRequest {
            url: url.clone(),
            method: "GET".into(),
            headers: vec![
                ("User-Agent".into(), ua()),
                ("Accept".into(), "application/octet-stream".into()),
            ],
            body: None,
        };
        let res = (deps.fetch)(&req, max)
            .map_err(|e| format!("download failed ({}): {e}", display_url(&url)))?;
        match res.status {
            200 => return Ok(res.body),
            301 | 302 | 303 | 307 | 308 => {
                url = header_of(&res.headers, "location")
                    .ok_or_else(|| format!("{} redirected without a Location", display_url(&url)))?
                    .to_string();
            }
            404 => return Err(format!("{} was not found (HTTP 404)", display_url(&url))),
            s => return Err(format!("download failed ({}): HTTP {s}", display_url(&url))),
        }
    }
    Err("too many redirects".into())
}

/// Remove a file when dropped, unless disarmed.
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// `.authproxy.update-<pid>`; on Windows `.authproxy.update-<pid>.exe`, so the smoke run can start it.
pub fn temp_name(file_name: &str, pid: u32) -> String {
    match file_name.strip_suffix(".exe") {
        Some(stem) => format!(".{stem}.update-{pid}.exe"),
        None => format!(".{file_name}.update-{pid}"),
    }
}

/// Download, verify and swap in `plan.latest` over `plan.resolved` (ADR-071 §5.2).
pub fn self_update(plan: &Plan, deps: &UpdateDeps) -> Result<(), String> {
    let exe = &plan.resolved;
    let target = deps.target.ok_or("no release build for this platform")?;
    let dir = exe
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", exe.display()))?;
    let file_name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("the binary's file name is not UTF-8")?;

    // 1. Writable? The temp file sits next to the binary, so the final rename stays on one file system.
    let tmp_path = dir.join(temp_name(file_name, std::process::id()));
    let mut open = fs::OpenOptions::new();
    open.write(true).create_new(true);
    // Private while it is written and checked: nobody else may open it for writing and change the bytes after the
    // hash check (the rename keeps the inode). Executable only after `sync_all`, below.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open
        .open(&tmp_path)
        .map_err(|e| format!("can't write to {} ({e})", dir.display()))?;
    let mut tmp = TempFile {
        path: tmp_path.clone(),
        armed: true,
    };

    // 2. Download the binary and the checksums of the same release.
    let base = format!(
        "https://github.com/{}/releases/download/v{}",
        plan.tool.repo,
        fmt_version(plan.latest)
    );
    let asset = asset_name(&plan.tool, target);
    (deps.err)(&format!(
        "Downloading {asset} {}…",
        fmt_version(plan.latest)
    ));
    let bytes = download(&format!("{base}/{asset}"), MAX_BINARY_BYTES, deps)?;
    let sums_bytes = download(&format!("{base}/SHA256SUMS"), MAX_SUMS_BYTES, deps)?;
    let sums = String::from_utf8_lossy(&sums_bytes);

    // 3. Verify.
    let expected =
        sha256_for(&sums, &asset).ok_or_else(|| format!("{asset} is not listed in SHA256SUMS"))?;
    let actual = sha256_hex(&bytes);
    if expected != actual {
        return Err(format!(
            "checksum mismatch for {asset} (expected {expected}, got {actual}); nothing was changed"
        ));
    }

    // 4. Write, make it executable, and check that it runs and is the version we asked for.
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("can't write {} ({e})", tmp_path.display()))?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("can't make {} executable ({e})", tmp_path.display()))?;
    }
    match (deps.version_of)(&tmp_path, &plan.tool) {
        Some(v) if v == plan.latest => {}
        Some(v) => {
            return Err(format!(
                "the downloaded binary reports {} instead of {}; nothing was changed",
                fmt_version(v),
                fmt_version(plan.latest)
            ))
        }
        None => {
            return Err(
                "the downloaded binary doesn't run on this machine; nothing was changed".into(),
            )
        }
    }

    // 5. Swap.
    match swap_into_place(&tmp_path, exe, cfg!(windows)) {
        Ok(()) => {
            tmp.armed = false;
            Ok(())
        }
        Err(SwapError { message, keep_new }) => {
            // The old binary couldn't be put back: keep the checked new one so nothing is lost.
            tmp.armed = !keep_new;
            Err(message)
        }
    }
}

#[derive(Debug)]
pub struct SwapError {
    pub message: String,
    /// The new binary must stay where it is (the old one is no longer at `exe`).
    pub keep_new: bool,
}

/// Replace `exe` with `new`. Unix: one atomic rename (a running process keeps its open file). Windows: a running
/// `.exe` can't be replaced but can be renamed: move it to `<exe>.old` first, and back if the second rename fails.
pub fn swap_into_place(new: &Path, exe: &Path, windows: bool) -> Result<(), SwapError> {
    let fail = |message: String, keep_new: bool| SwapError { message, keep_new };
    if windows {
        let old = old_path(exe);
        let _ = fs::remove_file(&old);
        fs::rename(exe, &old)
            .map_err(|e| fail(format!("can't move {} aside ({e})", exe.display()), false))?;
        if let Err(e) = fs::rename(new, exe) {
            return Err(match fs::rename(&old, exe) {
                Ok(()) => fail(
                    format!("can't put the new binary in place ({e}); the old one was restored"),
                    false,
                ),
                Err(e2) => fail(
                    format!(
                        "can't put the new binary in place ({e}) nor restore the old one ({e2}): the old binary is {}, the new one {}",
                        old.display(),
                        new.display()
                    ),
                    true,
                ),
            });
        }
        Ok(())
    } else {
        fs::rename(new, exe)
            .map_err(|e| fail(format!("can't replace {} ({e})", exe.display()), false))
    }
}

/// Where Windows' swap leaves the previous binary (`authproxy.exe.old`).
pub fn old_path(exe: &Path) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(".old");
    PathBuf::from(s)
}

/// Windows: delete the `.old` binary a previous update left (best effort; it was running then).
pub fn remove_stale_old_binary(exe: Option<&Path>) {
    if cfg!(windows) {
        if let Some(exe) = exe {
            let _ = fs::remove_file(old_path(exe));
        }
    }
}

/// A program on `PATH`: absolute entries only, `.exe` on Windows, an executable regular file.
pub fn find_in_path(program: &str, path_var: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        format!("{program}.exe")
    } else {
        program.to_string()
    };
    std::env::split_paths(path_var?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&name))
        .find(|p| is_runnable(p))
}

fn is_runnable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// `<path> --version`, killed after 5 s: the real `UpdateDeps::version_of`.
pub fn system_version_of(path: &Path, tool: &Tool) -> Option<Version> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let mut child = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    use std::io::Read;
    child
        .stdout
        .take()?
        .take(4096)
        .read_to_string(&mut out)
        .ok()?;
    version_from_output(&out, tool.bin)
}

/// Run a program with this terminal's stdio (a fixed argv, no shell): the real `UpdateDeps::run`.
pub fn system_run(program: &Path, args: &[String]) -> io::Result<i32> {
    let status = std::process::Command::new(program).args(args).status()?;
    Ok(status.code().unwrap_or(1))
}

/// An x86_64 process translated by Rosetta on Apple silicon (`sysctl.proc_translated` = 1).
pub fn running_under_rosetta() -> bool {
    if !(cfg!(target_os = "macos") && cfg!(target_arch = "x86_64")) {
        return false;
    }
    std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "sysctl.proc_translated"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
        .unwrap_or(false)
}

struct Options {
    check: bool,
    yes: bool,
    no_connector: bool,
    json: bool,
}

pub const HELP: &str = "\
Update authproxy-connector to the latest release.

Usage: authproxy-connector update [--check] [--yes]

How it is updated depends on how it was installed:
  Homebrew                 runs: brew upgrade getauthproxy/tap/authproxy-connector
  cargo install            runs: cargo install --locked --force --git … --tag vX.Y.Z authproxy-connector
  installer script / copy  downloads the release binary, checks it against the release's SHA256SUMS,
                           and replaces the old one
  container image          changes nothing: pull the new image and recreate the container
  package manager          changes nothing and tells you what to run

A running connector keeps the old version until you restart it.

Options:
  --check    show what would change and change nothing (exit 0: up to date, 10: an update exists)
  --yes, -y  don't ask before updating
  --json     with --check: the plan as JSON
";

fn parse_options(args: &[String], has_companion: bool) -> Result<Options, String> {
    let mut o = Options {
        check: false,
        yes: false,
        no_connector: false,
        json: false,
    };
    for a in args {
        match a.as_str() {
            "--check" => o.check = true,
            "--yes" | "-y" => o.yes = true,
            "--no-connector" if has_companion => o.no_connector = true,
            "--json" => o.json = true,
            other => return Err(format!("unknown option for `update`: {other}")),
        }
    }
    if o.json && !o.check {
        return Err("--json goes with --check".into());
    }
    Ok(o)
}

fn plan_json(plans: &[Plan]) -> Json {
    Json::Arr(
        plans
            .iter()
            .map(|p| {
                let command = match &p.action {
                    Action::Run(prog, args) => Json::Str(command_line(prog, args)),
                    Action::Manual(how) => Json::Str(how.clone()),
                    _ => Json::Null,
                };
                Json::Obj(vec![
                    ("name".into(), Json::Str(p.tool.bin.into())),
                    ("path".into(), Json::Str(p.resolved.display().to_string())),
                    ("current".into(), Json::Str(fmt_version(p.current))),
                    ("latest".into(), Json::Str(fmt_version(p.latest))),
                    ("method".into(), Json::Str(p.method.as_str().into())),
                    ("updateAvailable".into(), Json::Bool(p.needs_update())),
                    ("command".into(), command),
                ])
            })
            .collect(),
    )
}

/// `authproxy update [args]`. Returns the exit code.
pub fn run(args: &[String], deps: &UpdateDeps) -> i32 {
    if args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        (deps.out)(HELP.trim_end());
        return 0;
    }
    let opts = match parse_options(args, deps.companion.is_some()) {
        Ok(o) => o,
        Err(m) => {
            (deps.err)(&format!("error: {m}"));
            return 2;
        }
    };

    // This binary.
    let this = deps.this;
    let Some(this_path) = deps.current_exe.clone() else {
        (deps.err)(&format!(
            "error: can't find where this {} binary is",
            this.bin
        ));
        return 1;
    };
    let Some(this_current) = parse_version(deps.cli_version) else {
        (deps.err)(&format!(
            "error: this {} reports version {}, which isn't a release; update it by hand",
            this.bin, deps.cli_version
        ));
        return 1;
    };
    let this_latest = match latest_release(&this, deps) {
        Ok(v) => v,
        Err(m) => {
            (deps.err)(&format!("error: {m}"));
            return 1;
        }
    };
    let mut plans = vec![plan_for(this, this_path, this_current, this_latest, deps)];

    // The companion (the connector, for the CLI), when one is on PATH.
    if let Some(other) = deps.companion.filter(|_| !opts.no_connector) {
        if let Some(path) = (deps.find_program)(other.bin) {
            match (deps.version_of)(&path, &other) {
                None => (deps.err)(&format!(
                    "note: found {} but couldn't read its version; skipping it",
                    path.display()
                )),
                Some(current) => match latest_release(&other, deps) {
                    Ok(latest) => plans.push(plan_for(other, path, current, latest, deps)),
                    Err(m) => (deps.err)(&format!("note: skipping {}: {m}", other.bin)),
                },
            }
        }
    }

    if opts.check {
        if opts.json {
            (deps.out)(&plan_json(&plans).to_pretty());
        } else {
            for p in &plans {
                (deps.out)(&p.describe());
                if p.action == Action::SelfUpdate {
                    // ADR-071 Q4: `update` checks SHA-256 only; this is how to check the build provenance yourself.
                    (deps.out)(&format!(
                        "  To check the release's provenance yourself: gh attestation verify {} --repo {}",
                        deps.target
                            .map(|t| asset_name(&p.tool, t))
                            .unwrap_or_else(|| p.tool.bin.to_string()),
                        p.tool.repo
                    ));
                }
            }
        }
        return if plans.iter().any(Plan::needs_update) {
            10
        } else {
            0
        };
    }

    let todo: Vec<&Plan> = plans.iter().filter(|p| p.needs_update()).collect();
    for p in plans.iter().filter(|p| !p.needs_update()) {
        (deps.err)(&p.describe());
    }
    if todo.is_empty() {
        return 0;
    }
    for p in &todo {
        (deps.err)(&p.describe());
    }
    let runnable = todo
        .iter()
        .any(|p| matches!(p.action, Action::SelfUpdate | Action::Run(..)));
    if runnable && !opts.yes {
        if !deps.interactive {
            (deps.err)(&format!(
                "error: not a terminal, so nothing was changed: run `{} update --yes` to update",
                deps.this.bin
            ));
            return 1;
        }
        let answer = (deps.prompt)("Update now? [y/N] ").unwrap_or_default();
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            (deps.err)("Nothing was changed.");
            return 1;
        }
    }

    let mut code = 0;
    for p in todo {
        let ok = match &p.action {
            Action::SelfUpdate => match self_update(p, deps) {
                Ok(()) => {
                    (deps.err)(&format!(
                        "Updated {} {} → {}.",
                        p.tool.bin,
                        fmt_version(p.current),
                        fmt_version(p.latest)
                    ));
                    true
                }
                Err(m) => {
                    (deps.err)(&format!("error: {}: {m}", p.tool.bin));
                    if m.starts_with("can't write to") {
                        (deps.err)(&format!(
                            "Update it with the installer instead, or from https://github.com/{}/releases",
                            p.tool.repo
                        ));
                    }
                    false
                }
            },
            Action::Run(program, args) => match run_managed(p, program, args, deps) {
                0 => true,
                c => {
                    // ADR-071 §5.1: the tool's own exit code becomes the update's.
                    if code == 0 {
                        code = c;
                    }
                    false
                }
            },
            Action::Manual(how) => {
                (deps.err)(&format!("{}: {how}", p.tool.bin));
                false
            }
            Action::UpToDate | Action::Ahead => true,
        };
        if !ok && code == 0 {
            code = 1;
        }
        if ok && p.tool == CONNECTOR {
            (deps.err)("Restart any running authproxy-connector to use the new version.");
        }
    }
    code
}

/// Run brew / cargo, then check the version it left. 0 on success, else the tool's exit code (1 when it has none).
fn run_managed(p: &Plan, program: &str, args: &[String], deps: &UpdateDeps) -> i32 {
    let Some(prog_path) = (deps.find_program)(program) else {
        (deps.err)(&format!(
            "error: {} was installed with {program}, which isn't on your PATH. Run: {}",
            p.tool.bin,
            command_line(program, args)
        ));
        return 1;
    };
    (deps.err)(&format!("$ {}", command_line(program, args)));
    match (deps.run)(&prog_path, args) {
        Ok(0) => {}
        Ok(code) => {
            (deps.err)(&format!("error: {program} exited with {code}"));
            return if code == 0 { 1 } else { code };
        }
        Err(e) => {
            (deps.err)(&format!("error: couldn't run {program}: {e}"));
            return 1;
        }
    }
    // Through `PATH` (Homebrew's `bin/` symlink to the new keg), not the resolved path of the old keg, which brew
    // may keep after an upgrade.
    let check = (deps.find_program)(p.tool.bin).unwrap_or_else(|| p.path.clone());
    match (deps.version_of)(&check, &p.tool) {
        Some(v) if v >= p.latest => {
            (deps.err)(&format!("Updated {} → {}.", p.tool.bin, fmt_version(v)));
            0
        }
        Some(v) if p.method == Method::Homebrew => {
            (deps.err)(&format!(
                "{} is still {}: the Homebrew tap doesn't have {} yet. Try again later.",
                p.tool.bin,
                fmt_version(v),
                fmt_version(p.latest)
            ));
            1
        }
        _ => {
            (deps.err)(&format!(
                "{program} finished; check with `{} --version`.",
                p.tool.bin
            ));
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpcore::HttpResponse;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[test]
    fn versions_are_strict() {
        assert_eq!(parse_version("0.1.1"), Some((0, 1, 1)));
        assert_eq!(parse_version("10.20.9999"), Some((10, 20, 9999)));
        for bad in [
            "",
            "0.1",
            "0.1.1.1",
            "v0.1.1",
            "0.1.1-rc.1",
            "01.1.1",
            "1.10000.0",
            " 0.1.1",
            "a.b.c",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        assert!((0, 10, 0) > (0, 9, 9));
        assert_eq!(
            version_from_output("authproxy 0.5.0\n", "authproxy"),
            Some((0, 5, 0))
        );
        assert_eq!(
            version_from_output(
                "authproxy-connector 0.1.1 (linux-x64)",
                "authproxy-connector"
            ),
            Some((0, 1, 1))
        );
        assert_eq!(
            version_from_output("authproxy 0.5.0", "authproxy-connector"),
            None
        );
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn install_methods() {
        let none = env_of(&[("HOME", "/home/me")]);
        assert_eq!(
            detect_method(
                Path::new("/opt/homebrew/Cellar/authproxy/0.5.0/bin/authproxy"),
                &none
            ),
            Method::Homebrew
        );
        assert_eq!(
            detect_method(Path::new("/home/linuxbrew/.linuxbrew/Cellar/authproxy-connector/0.3.0/bin/authproxy-connector"), &none),
            Method::Homebrew
        );
        assert_eq!(
            detect_method(Path::new("/home/me/.cargo/bin/authproxy"), &none),
            Method::Cargo
        );
        let cargo_home = env_of(&[("HOME", "/home/me"), ("CARGO_HOME", "/srv/cargo")]);
        assert_eq!(
            detect_method(Path::new("/srv/cargo/bin/authproxy"), &cargo_home),
            Method::Cargo
        );
        assert_eq!(
            detect_method(Path::new("/home/me/.cargo/bin/authproxy"), &cargo_home),
            Method::Unmanaged
        );
        assert_eq!(
            detect_method(Path::new("/home/me/.local/bin/authproxy"), &none),
            Method::Unmanaged
        );
        assert_eq!(
            detect_method(Path::new("/usr/local/bin/authproxy"), &none),
            Method::Unmanaged
        );
        assert_eq!(
            detect_method(Path::new("/usr/bin/authproxy"), &none),
            Method::System
        );
        assert_eq!(
            detect_method(Path::new("/nix/store/abc-authproxy/bin/authproxy"), &none),
            Method::System
        );
        assert_eq!(
            detect_method(
                Path::new(r"C:\Program Files\authproxy\authproxy.exe"),
                &none
            ),
            Method::System
        );
        let container = env_of(&[("AUTHPROXY_INSTALL_METHOD", "container")]);
        assert_eq!(
            detect_method(Path::new("/authproxy-connector"), &container),
            Method::Container
        );
    }

    #[test]
    fn checksums_and_assets() {
        let hex = "a".repeat(64);
        let sums = format!("{hex}  authproxy-x86_64-unknown-linux-musl\n{}  *authproxy-x86_64-pc-windows-msvc.exe\n", "B".repeat(64));
        assert_eq!(
            sha256_for(&sums, "authproxy-x86_64-unknown-linux-musl"),
            Some(hex.clone())
        );
        assert_eq!(
            sha256_for(&sums, "authproxy-x86_64-pc-windows-msvc.exe"),
            Some("b".repeat(64))
        );
        assert_eq!(
            sha256_for(&sums, "authproxy-x86_64-unknown-linux-musl.tar.gz"),
            None
        );
        assert_eq!(sha256_for("xyz  authproxy-x", "authproxy-x"), None);
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            asset_name(&CLI, "x86_64-pc-windows-msvc"),
            "authproxy-x86_64-pc-windows-msvc.exe"
        );
        assert_eq!(
            asset_name(&CONNECTOR, "aarch64-apple-darwin"),
            "authproxy-connector-aarch64-apple-darwin"
        );
        assert!(allowed_url(
            "https://github.com/getauthproxy/cli/releases/download/v1.0.0/x"
        ));
        assert!(allowed_url(
            "https://release-assets.githubusercontent.com/x?y"
        ));
        assert!(!allowed_url("http://github.com/x"));
        assert!(!allowed_url("https://github.com.evil.example/x"));
        assert!(!allowed_url("https://evilgithub.com/x"));
        assert!(!allowed_url("https://x.objects.githubusercontent.com/x"));
        assert!(!allowed_url("https://evil.example/github.com/x"));
    }

    #[test]
    fn managed_commands() {
        assert_eq!(
            managed_command(&CONNECTOR, &Method::Homebrew, (0, 4, 0)),
            Some((
                "brew".into(),
                vec![
                    "upgrade".into(),
                    "getauthproxy/tap/authproxy-connector".into()
                ]
            ))
        );
        let (p, a) = managed_command(&CLI, &Method::Cargo, (0, 6, 0)).unwrap();
        assert_eq!(
            command_line(&p, &a),
            "cargo install --locked --force --git https://github.com/getauthproxy/cli --tag v0.6.0 authproxy"
        );
        assert_eq!(managed_command(&CLI, &Method::Unmanaged, (0, 6, 0)), None);
    }

    // ---- The whole flow, with a fake GitHub ------------------------------------------------------------------

    /// A fake answer: status, headers, body.
    type Route = (u16, Vec<(String, String)>, Vec<u8>);

    struct World {
        dir: PathBuf,
        /// url → (status, headers, body)
        routes: RefCell<HashMap<String, Route>>,
        requested: RefCell<Vec<String>>,
        out: RefCell<Vec<String>>,
        err: RefCell<Vec<String>>,
        ran: RefCell<Vec<String>>,
        saw_temp: std::cell::Cell<bool>,
        exe_override: RefCell<Option<PathBuf>>,
        /// The connector found on PATH.
        connector: Option<PathBuf>,
        /// `authproxy` found on PATH (Homebrew's `bin/` symlink), when it differs from the running binary.
        cli_on_path: Option<PathBuf>,
        /// brew / cargo's exit code.
        tool_exit: i32,
        this: Tool,
        companion: Option<Tool>,
    }

    fn tmpdir() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("apcli-update-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(&d).unwrap()
    }

    const TARGET: &str = "x86_64-unknown-linux-musl";

    impl World {
        fn new() -> World {
            World {
                dir: tmpdir(),
                routes: RefCell::new(HashMap::new()),
                requested: RefCell::new(vec![]),
                out: RefCell::new(vec![]),
                err: RefCell::new(vec![]),
                ran: RefCell::new(vec![]),
                saw_temp: std::cell::Cell::new(false),
                exe_override: RefCell::new(None),
                connector: None,
                cli_on_path: None,
                tool_exit: 0,
                this: CLI,
                companion: Some(CONNECTOR),
            }
        }
        fn route(&self, url: &str, status: u16, headers: &[(&str, &str)], body: &[u8]) {
            self.routes.borrow_mut().insert(
                url.into(),
                (
                    status,
                    headers
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                    body.to_vec(),
                ),
            );
        }
        fn latest(&self, tool: &Tool, v: &str) {
            self.route(
                &format!("https://github.com/{}/releases/latest", tool.repo),
                302,
                &[(
                    "Location",
                    &format!("https://github.com/{}/releases/tag/v{v}", tool.repo),
                )],
                b"",
            );
        }
        /// A release with the raw binary behind a redirect to asset storage, and its SHA256SUMS.
        fn release(&self, tool: &Tool, v: &str, binary: &[u8], sums_hex: Option<String>) {
            let asset = asset_name(tool, TARGET);
            let base = format!("https://github.com/{}/releases/download/v{v}", tool.repo);
            let storage = format!(
                "https://release-assets.githubusercontent.com/{}/{asset}?sig=x",
                tool.repo
            );
            self.route(
                &format!("{base}/{asset}"),
                302,
                &[("location", &storage)],
                b"",
            );
            self.route(&storage, 200, &[], binary);
            let hex = sums_hex.unwrap_or_else(|| sha256_hex(binary));
            self.route(
                &format!("{base}/SHA256SUMS"),
                200,
                &[],
                format!("{}  other\n{hex}  {asset}\n", "0".repeat(64)).as_bytes(),
            );
        }
        fn exe(&self, name: &str, content: &str) -> PathBuf {
            let p = self.dir.join(name);
            fs::write(&p, content).unwrap();
            p
        }
    }

    /// Like [`run_update`], with the running binary at `exe` (not `<dir>/<bin>`).
    fn run_update_at(w: &World, exe: &Path, args: &[&str], cli_version: &str) -> i32 {
        *w.exe_override.borrow_mut() = Some(exe.to_path_buf());
        run_update(w, args, cli_version, false, "")
    }

    /// Run `authproxy update` in the world. Binaries are text files "<bin> <version>"; `--version` reads them.
    fn run_update(
        w: &World,
        args: &[&str],
        cli_version: &str,
        interactive: bool,
        answer: &str,
    ) -> i32 {
        let exe = w
            .exe_override
            .borrow()
            .clone()
            .unwrap_or_else(|| w.dir.join(w.this.bin));
        let get = |req: &HttpRequest| -> io::Result<HttpResponse> {
            w.requested.borrow_mut().push(req.url.clone());
            let routes = w.routes.borrow();
            let (status, headers, body) =
                routes
                    .get(&req.url)
                    .cloned()
                    .unwrap_or((404, vec![], vec![]));
            Ok(HttpResponse {
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
                headers,
            })
        };
        let fetch = |req: &HttpRequest, max: usize| -> io::Result<BytesResponse> {
            w.requested.borrow_mut().push(req.url.clone());
            // While downloading, the temp file is private (review of cli#14: no other user may write to it).
            #[cfg(unix)]
            for e in fs::read_dir(&w.dir).unwrap() {
                let e = e.unwrap();
                if e.file_name().to_string_lossy().contains(".update-") {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = e.metadata().unwrap().permissions().mode();
                    assert_eq!(mode & 0o077, 0, "temp file mode {mode:o}");
                    w.saw_temp.set(true);
                }
            }
            let routes = w.routes.borrow();
            let (status, headers, body) =
                routes
                    .get(&req.url)
                    .cloned()
                    .unwrap_or((404, vec![], vec![]));
            if body.len() > max {
                return Err(io::Error::other("too large"));
            }
            Ok(BytesResponse {
                status,
                headers,
                body,
            })
        };
        let out = |s: &str| w.out.borrow_mut().push(s.to_string());
        let err = |s: &str| w.err.borrow_mut().push(s.to_string());
        let answer = answer.to_string();
        let prompt = move |_: &str| Some(answer.clone());
        let env = env_of(&[("HOME", "/nonexistent-home")]);
        let connector = w.connector.clone();
        let cli_on_path = w.cli_on_path.clone();
        let find_program = move |name: &str| -> Option<PathBuf> {
            match name {
                "authproxy-connector" => connector.clone(),
                "authproxy" => cli_on_path.clone(),
                "brew" => Some(PathBuf::from("/opt/homebrew/bin/brew")),
                _ => None,
            }
        };
        let run_prog = |p: &Path, args: &[String]| -> io::Result<i32> {
            w.ran
                .borrow_mut()
                .push(format!("{} {}", p.display(), args.join(" ")));
            Ok(w.tool_exit)
        };
        let version_of = |p: &Path, tool: &Tool| -> Option<Version> {
            version_from_output(&fs::read_to_string(p).ok()?, tool.bin)
        };
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let deps = UpdateDeps {
            get: &get,
            fetch: &fetch,
            out: &out,
            err: &err,
            prompt: &prompt,
            interactive,
            env: &env,
            this: w.this,
            companion: w.companion,
            current_exe: Some(exe),
            cli_version,
            find_program: &find_program,
            run: &run_prog,
            version_of: &version_of,
            target: Some(TARGET),
        };
        run(&args, &deps)
    }

    #[test]
    fn self_update_replaces_the_binary_after_checking_it() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        w.latest(&CLI, "0.6.0");
        w.release(&CLI, "0.6.0", b"authproxy 0.6.0", None);
        assert_eq!(
            run_update(&w, &["--yes"], "0.5.0", false, ""),
            0,
            "{:?}",
            w.err.borrow()
        );
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy")).unwrap(),
            "authproxy 0.6.0"
        );
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l == "Updated authproxy 0.5.0 → 0.6.0."));
        #[cfg(unix)]
        assert!(w.saw_temp.get(), "the mode check ran");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(w.dir.join("authproxy"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        // No temp file left behind; on Windows the previous binary waits as `authproxy.old` for the next run.
        let mut left: Vec<String> = fs::read_dir(&w.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        let expected: &[&str] = if cfg!(windows) {
            &["authproxy", "authproxy.old"]
        } else {
            &["authproxy"]
        };
        assert_eq!(left, expected);
        // Every request went to GitHub over HTTPS.
        assert!(w.requested.borrow().iter().all(|u| allowed_url(u)));
    }

    #[test]
    fn a_checksum_mismatch_changes_nothing() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        w.latest(&CLI, "0.6.0");
        w.release(&CLI, "0.6.0", b"authproxy 0.6.0", Some("f".repeat(64)));
        assert_eq!(run_update(&w, &["--yes"], "0.5.0", false, ""), 1);
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy")).unwrap(),
            "authproxy 0.5.0"
        );
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l.contains("checksum mismatch")));
        assert_eq!(fs::read_dir(&w.dir).unwrap().count(), 1);
    }

    #[test]
    fn a_binary_that_reports_another_version_changes_nothing() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        w.latest(&CLI, "0.6.0");
        w.release(&CLI, "0.6.0", b"authproxy 0.5.9", None);
        assert_eq!(run_update(&w, &["--yes"], "0.5.0", false, ""), 1);
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy")).unwrap(),
            "authproxy 0.5.0"
        );
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l.contains("reports 0.5.9 instead of 0.6.0")));
    }

    #[test]
    fn a_redirect_off_github_is_refused() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        w.latest(&CLI, "0.6.0");
        let asset = asset_name(&CLI, TARGET);
        w.route(
            &format!("https://github.com/getauthproxy/cli/releases/download/v0.6.0/{asset}"),
            302,
            &[("Location", "https://evil.example/authproxy")],
            b"",
        );
        assert_eq!(run_update(&w, &["--yes"], "0.5.0", false, ""), 1);
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l.contains("not a GitHub release URL")));
        assert!(!w.requested.borrow().iter().any(|u| u.contains("evil")));
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy")).unwrap(),
            "authproxy 0.5.0"
        );
    }

    #[test]
    fn check_changes_nothing_and_exits_10_when_an_update_exists() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        w.latest(&CLI, "0.6.0");
        assert_eq!(run_update(&w, &["--check"], "0.5.0", false, ""), 10);
        assert!(w.out.borrow()[0].starts_with("authproxy 0.5.0 → 0.6.0 (self-update in "));
        assert_eq!(
            w.out.borrow()[1],
            "  To check the release's provenance yourself: gh attestation verify authproxy-x86_64-unknown-linux-musl --repo getauthproxy/cli"
        );
        assert_eq!(w.requested.borrow().len(), 1, "only the latest lookup");
        let w = World::new();
        w.exe("authproxy", "authproxy 0.6.0");
        w.latest(&CLI, "0.6.0");
        assert_eq!(
            run_update(&w, &["--check", "--json"], "0.6.0", false, ""),
            0
        );
        let out = w.out.borrow().join("\n");
        assert!(out.contains("\"updateAvailable\": false"), "{out}");
    }

    #[test]
    fn without_a_terminal_or_a_yes_nothing_changes() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        w.latest(&CLI, "0.6.0");
        w.release(&CLI, "0.6.0", b"authproxy 0.6.0", None);
        assert_eq!(run_update(&w, &[], "0.5.0", false, ""), 1);
        assert!(w.err.borrow().iter().any(|l| l.contains("--yes")));
        assert_eq!(run_update(&w, &[], "0.5.0", true, "n"), 1);
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy")).unwrap(),
            "authproxy 0.5.0"
        );
        assert_eq!(run_update(&w, &[], "0.5.0", true, "y\n"), 0);
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy")).unwrap(),
            "authproxy 0.6.0"
        );
    }

    #[test]
    fn up_to_date_and_ahead_do_nothing() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.6.0");
        w.latest(&CLI, "0.6.0");
        assert_eq!(run_update(&w, &[], "0.6.0", false, ""), 0);
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l == "authproxy 0.6.0 is up to date."));
        let w = World::new();
        w.exe("authproxy", "authproxy 0.7.0");
        w.latest(&CLI, "0.6.0");
        assert_eq!(run_update(&w, &["--yes"], "0.7.0", false, ""), 0);
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy")).unwrap(),
            "authproxy 0.7.0"
        );
    }

    #[test]
    fn an_old_connector_on_path_is_updated_too() {
        let mut w = World::new();
        w.exe("authproxy", "authproxy 0.6.0");
        w.connector = Some(w.exe(
            "authproxy-connector",
            "authproxy-connector 0.1.1 (linux-x64)",
        ));
        w.latest(&CLI, "0.6.0");
        w.latest(&CONNECTOR, "0.4.0");
        w.release(
            &CONNECTOR,
            "0.4.0",
            b"authproxy-connector 0.4.0 (linux-x64)",
            None,
        );
        assert_eq!(
            run_update(&w, &["--yes"], "0.6.0", false, ""),
            0,
            "{:?}",
            w.err.borrow()
        );
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy-connector")).unwrap(),
            "authproxy-connector 0.4.0 (linux-x64)"
        );
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l.contains("Restart any running authproxy-connector")));
        // --no-connector leaves it alone.
        let mut w = World::new();
        w.exe("authproxy", "authproxy 0.6.0");
        w.connector = Some(w.exe(
            "authproxy-connector",
            "authproxy-connector 0.1.1 (linux-x64)",
        ));
        w.latest(&CLI, "0.6.0");
        assert_eq!(
            run_update(&w, &["--yes", "--no-connector"], "0.6.0", false, ""),
            0
        );
        assert!(!w.requested.borrow().iter().any(|u| u.contains("connector")));
    }

    #[test]
    fn a_homebrew_install_runs_brew_and_never_writes_the_cellar() {
        let w = World::new();
        let cellar = w
            .dir
            .join("Cellar")
            .join("authproxy-connector")
            .join("0.3.0")
            .join("bin");
        fs::create_dir_all(&cellar).unwrap();
        let mut w = w;
        let conn = cellar.join("authproxy-connector");
        fs::write(&conn, "authproxy-connector 0.3.0 (linux-x64)").unwrap();
        w.connector = Some(conn.clone());
        w.exe("authproxy", "authproxy 0.6.0");
        w.latest(&CLI, "0.6.0");
        w.latest(&CONNECTOR, "0.4.0");
        // brew "succeeds" but the tap is behind: the version is still 0.3.0.
        assert_eq!(run_update(&w, &["--yes"], "0.6.0", false, ""), 1);
        assert_eq!(
            w.ran.borrow().as_slice(),
            ["/opt/homebrew/bin/brew upgrade getauthproxy/tap/authproxy-connector"]
        );
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l == "$ brew upgrade getauthproxy/tap/authproxy-connector"));
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l.contains("the Homebrew tap doesn't have 0.4.0 yet")));
        assert!(!w
            .requested
            .borrow()
            .iter()
            .any(|u| u.contains("/download/")));
        assert_eq!(
            fs::read_to_string(&conn).unwrap(),
            "authproxy-connector 0.3.0 (linux-x64)"
        );
    }

    #[test]
    fn the_connector_updates_itself_alone() {
        let mut w = World::new();
        w.this = CONNECTOR;
        w.companion = None;
        w.exe(
            "authproxy-connector",
            "authproxy-connector 0.4.0 (linux-x64)",
        );
        w.latest(&CONNECTOR, "0.5.0");
        w.release(
            &CONNECTOR,
            "0.5.0",
            b"authproxy-connector 0.5.0 (linux-x64)",
            None,
        );
        assert_eq!(
            run_update(&w, &["--yes"], "0.4.0", false, ""),
            0,
            "{:?}",
            w.err.borrow()
        );
        assert_eq!(
            fs::read_to_string(w.dir.join("authproxy-connector")).unwrap(),
            "authproxy-connector 0.5.0 (linux-x64)"
        );
        assert!(!w
            .requested
            .borrow()
            .iter()
            .any(|u| u.contains("getauthproxy/cli")));
        assert_eq!(run_update(&w, &["--no-connector"], "0.5.0", false, ""), 2);
    }

    #[test]
    fn after_brew_the_version_is_read_through_path_not_the_old_keg() {
        let mut w = World::new();
        let old_keg = w
            .dir
            .join("Cellar")
            .join("authproxy")
            .join("0.5.0")
            .join("bin");
        fs::create_dir_all(&old_keg).unwrap();
        let old = old_keg.join("authproxy");
        fs::write(&old, "authproxy 0.5.0").unwrap();
        // The running binary resolves into the old keg (Linux `current_exe`); PATH's symlink already points at 0.6.0.
        w.cli_on_path = Some(w.exe("bin-authproxy", "authproxy 0.6.0"));
        w.companion = None;
        w.latest(&CLI, "0.6.0");
        let code = run_update_at(&w, &old, &["--yes"], "0.5.0");
        assert_eq!(code, 0, "{:?}", w.err.borrow());
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l == "Updated authproxy → 0.6.0."));
    }

    #[test]
    fn a_failing_tool_s_exit_code_is_the_update_s() {
        let mut w = World::new();
        let keg = w
            .dir
            .join("Cellar")
            .join("authproxy")
            .join("0.5.0")
            .join("bin");
        fs::create_dir_all(&keg).unwrap();
        let exe = keg.join("authproxy");
        fs::write(&exe, "authproxy 0.5.0").unwrap();
        w.companion = None;
        w.tool_exit = 7;
        w.latest(&CLI, "0.6.0");
        assert_eq!(run_update_at(&w, &exe, &["--yes"], "0.5.0"), 7);
        assert!(w
            .err
            .borrow()
            .iter()
            .any(|l| l == "error: brew exited with 7"));
    }

    #[test]
    fn display_url_shows_a_plain_host_only() {
        assert_eq!(
            display_url("https://release-assets.githubusercontent.com/x?sig=secret"),
            "https://release-assets.githubusercontent.com/…"
        );
        assert_eq!(
            display_url("https://evil.example\x1b[2J/x"),
            "an unexpected address"
        );
        assert_eq!(display_url("javascript:alert(1)"), "an unexpected address");
    }

    #[test]
    fn temp_names() {
        assert_eq!(temp_name("authproxy", 42), ".authproxy.update-42");
        assert_eq!(temp_name("authproxy.exe", 42), ".authproxy.update-42.exe");
    }

    #[test]
    fn the_windows_swap_moves_the_old_binary_aside_and_restores_it_on_failure() {
        let w = World::new();
        let exe = w.exe("authproxy.exe", "old");
        let new = w.exe(".authproxy.update-1.exe", "new");
        swap_into_place(&new, &exe, true).unwrap();
        assert_eq!(fs::read_to_string(&exe).unwrap(), "new");
        assert_eq!(fs::read_to_string(old_path(&exe)).unwrap(), "old");
        // The new file is missing: the second rename fails, the old binary comes back.
        let err = swap_into_place(&w.dir.join("missing.exe"), &exe, true).unwrap_err();
        assert!(
            err.message.contains("the old one was restored"),
            "{}",
            err.message
        );
        assert!(!err.keep_new);
        assert_eq!(fs::read_to_string(&exe).unwrap(), "new");
    }

    #[test]
    fn usage_errors() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        assert_eq!(run_update(&w, &["--bogus"], "0.5.0", false, ""), 2);
        assert_eq!(run_update(&w, &["--json"], "0.5.0", false, ""), 2);
        assert!(w.requested.borrow().is_empty());
        assert_eq!(run_update(&w, &["--help"], "0.5.0", false, ""), 0);
    }

    #[cfg(unix)]
    #[test]
    fn an_unwritable_directory_is_reported_not_escalated() {
        use std::os::unix::fs::PermissionsExt;
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        w.latest(&CLI, "0.6.0");
        w.release(&CLI, "0.6.0", b"authproxy 0.6.0", None);
        fs::set_permissions(&w.dir, fs::Permissions::from_mode(0o555)).unwrap();
        // Root can write anywhere: the check only means something for a normal user.
        let probe = w.dir.join(".probe");
        let root = fs::write(&probe, "").is_ok();
        let _ = fs::remove_file(&probe);
        let code = run_update(&w, &["--yes"], "0.5.0", false, "");
        fs::set_permissions(&w.dir, fs::Permissions::from_mode(0o755)).unwrap();
        if !root {
            assert_eq!(code, 1);
            assert!(w.err.borrow().iter().any(|l| l.contains("can't write to")));
            assert!(
                !w.requested
                    .borrow()
                    .iter()
                    .any(|u| u.contains("/download/")),
                "nothing downloaded"
            );
        }
    }

    #[test]
    fn latest_lookup_rejects_odd_answers() {
        let w = World::new();
        w.exe("authproxy", "authproxy 0.5.0");
        w.route(
            "https://github.com/getauthproxy/cli/releases/latest",
            302,
            &[(
                "Location",
                "https://github.com/getauthproxy/cli/releases/tag/v0.6.0-rc.1",
            )],
            b"",
        );
        assert_eq!(run_update(&w, &["--check"], "0.5.0", false, ""), 1);
        w.route(
            "https://github.com/getauthproxy/cli/releases/latest",
            200,
            &[],
            b"<html>",
        );
        assert_eq!(run_update(&w, &["--check"], "0.5.0", false, ""), 1);
    }
}
