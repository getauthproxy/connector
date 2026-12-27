//! The owner's program: found, started, watched and stopped, with everything it started.
//!
//! - **No shell of ours.** The program and its arguments are a list, from the owner's command line.
//!   A bare name is looked up in absolute `PATH` entries only. On Windows, `npx` is a `.cmd` file,
//!   which Windows runs through `cmd.exe`: std escapes the arguments for it, or refuses them.
//! - **No orphans.** `npx` starts the real server as a grandchild, and stopping `npx` alone leaves it
//!   running. On Unix the program gets a process group and signals go to the group; on Windows
//!   `taskkill /T` follows the tree. If the connector itself is killed, the program's stdin closes,
//!   which ends an MCP server that follows the specification.
//! - **stderr** goes to the owner's terminal, sanitized, and nowhere else.

use super::message::MAX_MESSAGE;
use crate::log;
use crate::protocol::sanitize_terminal_text;
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// How long each step of a stop may take: stdin closed, then SIGTERM, then SIGKILL.
const STOP_STEP: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(50);
/// Messages waiting for a program that doesn't read its stdin.
const STDIN_QUEUE: usize = 32;
/// And in bytes, past the first message.
const STDIN_QUEUE_BYTES: usize = 2 * MAX_MESSAGE;
const MAX_STDERR_LINE: usize = 4 * 1024;

/// What to run.
#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Also removed from the program's environment, besides `AUTHPROXY_*` (`--key-env`).
    pub secret_env: Vec<String>,
}

impl CommandSpec {
    pub fn resolve(command: &[String], path_var: Option<&OsStr>) -> Result<CommandSpec, String> {
        let (name, args) = command
            .split_first()
            .filter(|(n, _)| !n.is_empty())
            .ok_or("no program after `--`")?;
        let program = find(name, path_var).ok_or_else(|| {
            format!(
                "`{}` was not found (or can't be run). Is it installed and on your PATH?",
                sanitize_terminal_text(name)
            )
        })?;
        Ok(CommandSpec {
            program,
            args: args.to_vec(),
            secret_env: Vec::new(),
        })
    }

    /// The program's name for the log. Never its arguments: they can hold a key.
    pub fn name(&self) -> String {
        let stem = if cfg!(windows) {
            self.program.file_stem()
        } else {
            self.program.file_name()
        };
        sanitize_terminal_text(&stem.unwrap_or_default().to_string_lossy())
    }
}

/// `name` in upper case. Without regard to case everywhere, because Windows has none in these names.
fn is_secret(spec: &CommandSpec, name: &str) -> bool {
    spec.secret_env
        .iter()
        .any(|s| s.to_ascii_uppercase() == name)
}

fn runnable(p: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(p) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// The file itself, or on Windows with the extensions `CreateProcess` or `cmd.exe` can run.
fn candidates(p: &Path) -> Vec<PathBuf> {
    if cfg!(windows) && p.extension().is_none() {
        ["exe", "com", "cmd", "bat"]
            .iter()
            .map(|e| p.with_extension(e))
            .collect()
    } else {
        vec![p.to_path_buf()]
    }
}

fn find(name: &str, path_var: Option<&OsStr>) -> Option<PathBuf> {
    let as_path = Path::new(name);
    if as_path.components().count() > 1 || as_path.is_absolute() {
        // A path the owner typed (`./server.js`), relative to where they are.
        return candidates(as_path)
            .into_iter()
            .find(|p| runnable(p))
            .and_then(|p| std::path::absolute(p).ok());
    }
    std::env::split_paths(path_var?)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| candidates(&dir.join(name)))
        .find(|p| runnable(p))
}

/// One line of the program's stdout.
pub enum Line {
    Text(Vec<u8>),
    TooLong,
}

pub struct Process {
    pid: u32,
    stdin: Mutex<Option<SyncSender<Vec<u8>>>>,
    /// Bytes queued for its stdin.
    queued: Arc<AtomicUsize>,
    /// How it ended.
    ended: Mutex<Option<String>>,
    wake: Condvar,
    stopping: AtomicBool,
}

/// The process ids to kill if this process has to end at once ([`kill_all`]).
static LIVE: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// A second Ctrl-C: no grace left for anyone.
pub fn kill_all() {
    let live = std::mem::take(&mut *LIVE.lock().unwrap_or_else(|e| e.into_inner()));
    for pid in live {
        signal_tree(pid, true);
    }
}

#[cfg(unix)]
fn signal_tree(pid: u32, kill: bool) {
    use nix::sys::signal::{killpg, Signal};
    use nix::unistd::Pid;
    // The pid is also the group's id (`process_group(0)`). 0 and 1 would mean other processes.
    if let Some(pid) = i32::try_from(pid).ok().filter(|p| *p > 1) {
        let signal = if kill {
            Signal::SIGKILL
        } else {
            Signal::SIGTERM
        };
        let _ = killpg(Pid::from_raw(pid), signal);
    }
}

#[cfg(windows)]
fn signal_tree(pid: u32, _kill: bool) {
    // A console program can't be asked politely from here, so both steps end the tree.
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let _ = Command::new(Path::new(&root).join("System32").join("taskkill.exe"))
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

impl Process {
    /// Starts the program. `on_line` gets each line of its stdout, in order, on one thread;
    /// `on_end` is called once, after the last line, with how it ended and whether we stopped it.
    pub fn start(
        spec: &CommandSpec,
        on_line: impl FnMut(Line) + Send + 'static,
        on_end: impl FnOnce(String, bool) + Send + 'static,
    ) -> io::Result<Arc<Process>> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (name, _) in std::env::vars_os() {
            // The connector's own settings and credentials.
            let text = name.to_string_lossy().to_ascii_uppercase();
            if text.starts_with("AUTHPROXY_") || is_secret(spec, &text) {
                cmd.env_remove(&name);
            }
        }
        // Its own group: the terminal's Ctrl-C reaches the connector only, which stops it in order.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        #[cfg(windows)]
        {
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
            std::os::windows::process::CommandExt::creation_flags(
                &mut cmd,
                CREATE_NEW_PROCESS_GROUP,
            );
        }
        let mut child = cmd.spawn()?;
        let pid = child.id();
        LIVE.lock().unwrap_or_else(|e| e.into_inner()).push(pid);
        let (Some(mut stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            unreachable!("all three are piped");
        };

        let (to_stdin, from_us) = mpsc::sync_channel::<Vec<u8>>(STDIN_QUEUE);
        let process = Arc::new(Process {
            pid,
            stdin: Mutex::new(Some(to_stdin)),
            queued: Arc::new(AtomicUsize::new(0)),
            ended: Mutex::new(None),
            wake: Condvar::new(),
            stopping: AtomicBool::new(false),
        });
        let queued = process.queued.clone();
        // stdin closes when `Process::stop` drops the sender.
        let writer = std::thread::Builder::new()
            .name("mcp-stdin".into())
            .spawn(move || {
                for mut line in from_us {
                    let n = line.len();
                    line.push(b'\n');
                    let written = stdin.write_all(&line).and_then(|()| stdin.flush());
                    queued.fetch_sub(n, Ordering::SeqCst);
                    if written.is_err() {
                        return;
                    }
                }
            });
        let (read_all, all_read) = mpsc::channel::<()>();
        let reader = std::thread::Builder::new()
            .name("mcp-stdout".into())
            .spawn(move || {
                read_lines(stdout, MAX_MESSAGE, on_line);
                drop(read_all);
            });
        let name = spec.name();
        let errors = std::thread::Builder::new()
            .name("mcp-stderr".into())
            .spawn(move || {
                read_lines(stderr, MAX_STDERR_LINE, |l| {
                    if let Line::Text(t) = l {
                        log::program(&name, &String::from_utf8_lossy(&t));
                    }
                });
            });
        let watched = process.clone();
        let watcher = std::thread::Builder::new()
            .name("mcp-watch".into())
            .spawn(move || {
                // Nobody else would ever hear of the program's end: then rather none of us than half.
                let _fault = crate::EndOnFault;
                let how = watched.watch(&mut child);
                // The lines written before the end. Bounded: a process that left the group can
                // hold the pipe open.
                let _ = all_read.recv_timeout(Duration::from_secs(1));
                on_end(how, watched.stopping.load(Ordering::SeqCst));
            });
        if writer.is_err() || reader.is_err() || errors.is_err() || watcher.is_err() {
            signal_tree(pid, true);
            return Err(io::Error::other("no thread left"));
        }
        Ok(process)
    }

    /// Waits for the program, then ends whatever it left behind.
    fn watch(&self, child: &mut Child) -> String {
        let how = loop {
            match child.try_wait() {
                Ok(None) => std::thread::sleep(POLL),
                Ok(Some(status)) => break status.to_string(),
                Err(e) => break e.to_string(),
            }
        };
        // Right after the wait: a group id can't be given to another process while the group has
        // members, and with none left this does nothing.
        #[cfg(unix)]
        signal_tree(self.pid, true);
        LIVE.lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|p| *p != self.pid);
        *self.ended.lock().unwrap_or_else(|e| e.into_inner()) = Some(how.clone());
        self.wake.notify_all();
        how
    }

    /// Queues a message for the program. False when it ended, or reads nothing any more.
    pub fn send(&self, line: Vec<u8>) -> bool {
        let stdin = self.stdin.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tx) = stdin.as_ref() else {
            return false;
        };
        let n = line.len();
        let waiting = self.queued.fetch_add(n, Ordering::SeqCst);
        let sent = (waiting == 0 || waiting + n <= STDIN_QUEUE_BYTES) && tx.try_send(line).is_ok();
        if !sent {
            self.queued.fetch_sub(n, Ordering::SeqCst);
        }
        sent
    }

    fn ended_within(&self, d: Duration) -> bool {
        let deadline = Instant::now() + d;
        let mut g = self.ended.lock().unwrap_or_else(|e| e.into_inner());
        while g.is_none() {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            g = self
                .wake
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }

    /// Closes stdin, then SIGTERM, then SIGKILL, [`STOP_STEP`] apart. Returns once it ended.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.stdin.lock().unwrap_or_else(|e| e.into_inner()).take();
        if self.ended_within(STOP_STEP) {
            return;
        }
        signal_tree(self.pid, false);
        if self.ended_within(STOP_STEP) {
            return;
        }
        signal_tree(self.pid, true);
        self.ended_within(STOP_STEP);
    }
}

/// Lines without their end. One over `max` bytes is reported once and skipped.
fn read_lines(from: impl Read, max: usize, mut on_line: impl FnMut(Line)) {
    let mut from = BufReader::with_capacity(64 * 1024, from);
    let mut line: Vec<u8> = Vec::new();
    let mut skipping = false;
    loop {
        let (used, end) = match from.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok([]) | Err(_) => break,
            Ok(buf) => {
                let newline = buf.iter().position(|&b| b == b'\n');
                let part = &buf[..newline.unwrap_or(buf.len())];
                if !skipping && line.len() + part.len() > max {
                    skipping = true;
                    line = Vec::new();
                    on_line(Line::TooLong);
                }
                if !skipping {
                    line.extend_from_slice(part);
                }
                (
                    part.len() + usize::from(newline.is_some()),
                    newline.is_some(),
                )
            }
        };
        from.consume(used);
        if end && !std::mem::take(&mut skipping) {
            on_line(Line::Text(std::mem::take(&mut line)));
        }
    }
    if !skipping && !line.is_empty() {
        on_line(Line::Text(line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_and_long_lines() {
        let mut got = Vec::new();
        read_lines(&b"ab\n\ntoolong\ncd"[..], 4, |l| {
            got.push(match l {
                Line::Text(t) => String::from_utf8(t).unwrap(),
                Line::TooLong => "<long>".into(),
            })
        });
        assert_eq!(got, ["ab", "", "<long>", "cd"]);
    }

    #[test]
    fn the_key_is_removed_whatever_its_case() {
        let spec = CommandSpec {
            program: PathBuf::new(),
            args: Vec::new(),
            secret_env: vec!["My_Key".into()],
        };
        assert!(is_secret(&spec, "MY_KEY") && !is_secret(&spec, "MY_KEY_2"));
    }

    #[test]
    fn programs_come_from_absolute_path_entries_or_the_path_typed() {
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap();
        let name = exe.file_stem().unwrap().to_str().unwrap();
        let name = if cfg!(windows) {
            name.to_string()
        } else {
            exe.file_name().unwrap().to_str().unwrap().to_string()
        };
        assert_eq!(find(&name, Some(dir.as_os_str())), Some(exe.clone()));
        assert_eq!(find(&name, Some(OsStr::new("."))), None);
        assert_eq!(find(&name, None), None);
        assert_eq!(find(exe.to_str().unwrap(), None), Some(exe.clone()));
        assert!(CommandSpec::resolve(&[], None).is_err());
        assert!(CommandSpec::resolve(&["no-such-program-here".into()], None).is_err());
    }
}
