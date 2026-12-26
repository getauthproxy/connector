//! `authproxy-connector` binary entry.

use authproxy_connector::cli::{run, Deps};
use authproxy_connector::clock_now_ms;
use authproxy_connector::httpcore::HttpRequest;
use authproxy_connector::mcp;
use authproxy_connector::proxy::Outbound;
use authproxy_connector::tls;
use authproxy_connector::trust::Trust;
use authproxy_connector::tunnel::Control;
use authproxy_connector::update;
use std::io::{BufRead, IsTerminal, Write};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let current_exe = std::env::current_exe().ok();
    update::remove_stale_old_binary(current_exe.as_deref());

    // `authproxy-connector update` (ADR-071): no sign-in, no tunnel, only GitHub and this machine.
    if argv.first().map(String::as_str) == Some("update") {
        std::process::exit(run_update(&argv[1..], current_exe));
    }

    let ctl = Control::new();

    // Ctrl-C and SIGTERM (`docker stop`): the first one sends GOAWAY(0), lets streams in flight
    // finish (≤ 10 s) and closes 1000; a second one exits at once.
    let handler_ctl = ctl.clone();
    let _ = ctrlc::set_handler(move || {
        if !handler_ctl.request_stop() {
            mcp::kill_all();
            std::process::exit(130);
        }
    });

    let sleep = |ms: u64| std::thread::sleep(std::time::Duration::from_millis(ms));
    let trust = Trust::new();
    let outbound = Outbound::from_env(&|k| std::env::var(k).ok());
    let transport = |req: &HttpRequest| tls::transport(req, &trust, &outbound);
    let deps = Deps {
        transport: &transport,
        sleep: &sleep,
        now_ms: &clock_now_ms,
        ctl,
        trust: &trust,
        outbound: &outbound,
    };
    std::process::exit(run(&argv, &deps));
}

fn run_update(args: &[String], current_exe: Option<std::path::PathBuf>) -> i32 {
    let out = |s: &str| println!("{s}");
    let err = |s: &str| eprintln!("{s}");
    let prompt = |question: &str| -> Option<String> {
        eprint!("{question}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        match std::io::stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(line),
        }
    };
    let trust = Trust::for_update();
    let outbound = Outbound::from_env(&|k| std::env::var(k).ok());
    let get = |req: &HttpRequest| tls::transport(req, &trust, &outbound);
    let fetch = |req: &HttpRequest, max: usize| tls::fetch_bytes(req, max, &trust, &outbound);
    let env = |k: &str| std::env::var(k).ok();
    let find_program = |name: &str| update::find_in_path(name, std::env::var_os("PATH").as_deref());
    let version = authproxy_connector::config::cli_version();
    let ci = std::env::var("CI").is_ok_and(|v| !v.is_empty() && v != "0" && v != "false");
    let deps = update::UpdateDeps {
        get: &get,
        fetch: &fetch,
        out: &out,
        err: &err,
        prompt: &prompt,
        interactive: !ci && std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        env: &env,
        this: update::CONNECTOR,
        companion: None,
        current_exe,
        cli_version: &version,
        find_program: &find_program,
        run: &update::system_run,
        version_of: &update::system_version_of,
        target: update::target_triple(update::running_under_rosetta()),
    };
    update::run(args, &deps)
}
