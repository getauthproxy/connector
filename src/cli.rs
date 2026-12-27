//! Command line: `run`, `<port>`, `login`, `logout`, `version`, `help`.
//!
//! One binary for every tunnel use (ADR-040 §7.2, as amended 2026-11-30): always-on servers and
//! containers with a connector key, and laptops with a device-grant login. The control-plane CLI
//! (`authproxy`) is a separate project and knows nothing about tunnels.

use crate::api;
use crate::apps::Source;
use crate::config::{self, EnvConfig};
use crate::error::AppError;
use crate::http1::Target;
use crate::httpcore::Http;
use crate::log;
use crate::mcp::{self, Bridge, CommandSpec};
use crate::oauth::{self, PollHooks};
use crate::protocol::sanitize_terminal_text;
use crate::proxy::Outbound;
use crate::session;
use crate::several::{Several, Shared};
use crate::share;
use crate::store::{self, Credentials};
use crate::supervisor::{exit, Credential, Supervisor};
use crate::trust::opted_in;
use crate::trust::Trust;
use crate::tunnel::{Control, HostMode, Local, RunConfig};
use std::sync::Arc;

/// Scopes for the interactive login: minting connect tickets and creating sites (`<port>`).
const LOGIN_SCOPE: &str = "dashboard:read dashboard:write offline_access";
const MAX_STREAMS_CAP: u32 = 64;

pub const HELP: &str = "\
authproxy-connector: serve a local app behind AuthProxy over an outbound tunnel.

USAGE
  authproxy-connector run [<org>/<site>] --to <url>   Connect a site's tunnel
  authproxy-connector run [<org>/<site>] --mcp -- <program> [<args>…]
                                                      Serve an MCP server that speaks stdio, for a
                                                      site of type MCP
  authproxy-connector run --apps <file>               Serve several apps with one key: the connector
                                                      is made on the dashboard's Connectors page
  authproxy-connector <port>                          Tunnel http://localhost:<port> through your
                                                      site for this directory (created if needed;
                                                      the same site and URL as `authproxy share`)
  authproxy-connector login                           Sign in with your browser (interactive use)
  authproxy-connector logout                          Forget the saved login
  authproxy-connector update [--check] [--yes]        Update to the latest release (`update --help`)
  authproxy-connector version | help

CREDENTIALS
  Servers and containers: a connector key from the site's Tunnel panel, in
  AUTHPROXY_CONNECTOR_KEY, another variable (--key-env VAR), or a file (--key-file PATH,
  AUTHPROXY_CONNECTOR_KEY_FILE). The key names its site, so <org>/<site> is optional.
  A connector that serves several apps has one key for all of them, from its own page.
  Keys are never accepted as arguments.
  Laptops: `run <org>/<site>` with your `authproxy` CLI sign-in (read-only reuse of
  its session), or `authproxy-connector login`. A short-lived ticket is minted for
  every connection.

OPTIONS
  --to <url>              Local target, http(s)://host[:port] (env AUTHPROXY_CONNECTOR_TO)
  --host-header <mode>    rewrite (default: the app sees its own local address) |
                          preserve (it sees the site's: for an app configured with
                          that address, and for Rails, SvelteKit or Open WebUI)
                          (env AUTHPROXY_CONNECTOR_HOST_HEADER)
  --mcp -- <program> …    Instead of --to: run this program for each MCP session and serve it at
                          /mcp. Whoever may sign in to the site can use all it can do, with your
                          rights and files. No port is opened
  --to <url> --mcp        For an MCP server that speaks HTTP: a caller never tells it which folders
                          to open (MCP roots). Everything else passes as it is
  --mcp-max <n>           With --mcp: how many programs may run at once (default 8, at most 64)
  --mcp-new               With --mcp and a program: also serve clients of MCP 2026-07-28 in that version.
                          It doesn't name the conversation, so all conversations of one person in one
                          app then share a program, instead of one each (env AUTHPROXY_CONNECTOR_MCP_NEW=1)
  --apps <file>           Several apps: one line per app, where it runs on this machine:
                              grafana        = http://localhost:3000
                              n8n            = http://localhost:5678 --host-header preserve
                              server/observe = http://observe:8000
                          The dashboard says which apps this connector serves and shows each
                          line. The file is read again every minute, without a restart
                          (env AUTHPROXY_CONNECTOR_APPS_FILE)
  --app <line>            The same without a file, once per app: --app wiki=http://localhost:8080
                          (env AUTHPROXY_CONNECTOR_APPS, separated by `;`)
  --takeover              Replace another connector that holds this site
  --local-insecure-tls    Don't verify the local target's certificate (local leg only)
  --system-ca             On a network whose proxy re-signs TLS: also accept this system's CA
                          roots (or SSL_CERT_FILE / SSL_CERT_DIR) for AuthProxy. Whoever runs
                          that proxy can then read and change the tunnel's traffic and use
                          its credentials (env AUTHPROXY_CONNECTOR_SYSTEM_CA=1)
  --quiet                 No access log (with --mcp: nor what the program writes on stderr)
  --org <org>             The organization for `<port>` (when you belong to several)
  --name <name>           The project name for `<port>` (default: this directory's name)
  --allow <list>          For `<port>`: emails and @domains to ADD to who may sign in
                          (comma-separated, repeatable; `*` and public mail domains refused)
  --reset-allow           For `<port>`: who may sign in becomes you + this run's --allow
  --staging               Use AuthProxy's staging environment (env AUTHPROXY_ENV=staging)

EXIT CODES
  0 stopped  1 error  2 usage  3 credential or site refused  4 log in again
  5 another connector holds the site  6 upgrade the connector  10 `update --check`: an update exists

PROXY
  HTTPS_PROXY or ALL_PROXY (http://[user:password@]host:port) and NO_PROXY apply to the
  connections to AuthProxy and to `update`, never to your app. http:// proxies only.

UPDATE NOTICE
  An older connector says so in its log at the first connect (AUTHPROXY_NO_UPDATE_NOTICE=1: off).

Docs: https://authproxy.app/docs/tunnel
";

/// Parsed flags.
#[derive(Default, Debug)]
pub struct Opts {
    pub positional: Vec<String>,
    pub to: Option<String>,
    pub host_header: Option<String>,
    pub takeover: bool,
    pub key_env: Option<String>,
    pub key_file: Option<String>,
    /// The list of several apps: a file, or its lines one by one.
    pub apps: Option<String>,
    pub app: Vec<String>,
    pub local_insecure_tls: bool,
    pub system_ca: bool,
    pub quiet: bool,
    pub staging: bool,
    pub org: Option<String>,
    pub name: Option<String>,
    /// `--allow` values as given (each comma-separated); checked by [`share::parse_allow`].
    pub allow: Vec<String>,
    pub reset_allow: bool,
    pub mcp: bool,
    pub mcp_max: Option<String>,
    pub mcp_new: bool,
    /// What follows `--`: the program of `--mcp` and its arguments.
    pub command: Vec<String>,
    pub verbose: bool,
}

pub fn parse(argv: &[String]) -> Result<Opts, AppError> {
    let mut o = Opts::default();
    let mut i = 0;
    let value = |i: &mut usize, flag: &str| -> Result<String, AppError> {
        *i += 1;
        argv.get(*i)
            .cloned()
            .ok_or_else(|| AppError::Usage(format!("{flag} needs a value")))
    };
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            o.command = argv[i + 1..].to_vec();
            if !o.mcp {
                return Err(AppError::Usage(
                    "`--` introduces the program of --mcp: authproxy-connector run <org>/<site> --mcp -- <program>".into(),
                ));
            }
            break;
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (a, None),
        };
        let take = |i: &mut usize| -> Result<String, AppError> {
            match &inline {
                Some(v) => Ok(v.clone()),
                None => value(i, flag),
            }
        };
        match flag {
            "--to" => o.to = Some(take(&mut i)?),
            "--host-header" => o.host_header = Some(take(&mut i)?),
            "--key-env" => o.key_env = Some(take(&mut i)?),
            "--key-file" => o.key_file = Some(take(&mut i)?),
            "--apps" => o.apps = Some(take(&mut i)?),
            "--app" => o.app.push(take(&mut i)?),
            "--org" => o.org = Some(take(&mut i)?),
            "--name" => o.name = Some(take(&mut i)?),
            "--allow" => o.allow.push(take(&mut i)?),
            "--reset-allow" => {
                if inline.is_some() {
                    return Err(AppError::Usage(
                        "--reset-allow takes no value (leave it out to keep the list).".into(),
                    ));
                }
                o.reset_allow = true
            }
            "--mcp" => {
                if inline.is_some() {
                    return Err(AppError::Usage(
                        "--mcp takes no value: the program goes after `--`.".into(),
                    ));
                }
                o.mcp = true
            }
            "--mcp-max" => o.mcp_max = Some(take(&mut i)?),
            "--mcp-new" => o.mcp_new = true,
            "--takeover" => o.takeover = true,
            "--local-insecure-tls" => o.local_insecure_tls = true,
            "--system-ca" => {
                if inline.is_some() {
                    return Err(AppError::Usage(
                        "--system-ca takes no value (leave it out to accept only the built-in CA roots)."
                            .into(),
                    ));
                }
                o.system_ca = true
            }
            "--quiet" | "-q" => o.quiet = true,
            "--staging" => o.staging = true,
            "--verbose" | "-v" => o.verbose = true,
            "--key" | "--token" | "--ticket" => {
                return Err(AppError::Usage(
                    "Credentials are never accepted as arguments (anyone on this machine can read a command line). Use AUTHPROXY_CONNECTOR_KEY, --key-env VAR or --key-file PATH."
                        .into(),
                ))
            }
            "--help" | "-h" => o.positional.insert(0, "help".into()),
            "--version" | "-V" => o.positional.insert(0, "version".into()),
            f if f.starts_with('-') && f.len() > 1 => {
                return Err(AppError::Usage(format!("Unknown option {f}. See `authproxy-connector help`.")))
            }
            _ => o.positional.push(a.to_string()),
        }
        i += 1;
    }
    Ok(o)
}

pub struct Deps<'a> {
    pub transport: &'a crate::httpcore::TransportFn<'a>,
    pub sleep: &'a dyn Fn(u64),
    pub now_ms: &'a dyn Fn() -> i128,
    pub ctl: Arc<Control>,
    pub trust: &'a Trust,
    pub outbound: &'a Outbound,
}

pub fn run(argv: &[String], deps: &Deps) -> i32 {
    match dispatch(argv, deps) {
        Ok(code) => code,
        Err(e) => {
            log::error(&e.to_string());
            e.exit_code()
        }
    }
}

fn dispatch(argv: &[String], deps: &Deps) -> Result<i32, AppError> {
    let o = parse(argv)?;
    log::set_quiet(o.quiet);
    let env = config::resolve_env(o.staging)?;
    let http = Http {
        transport: deps.transport,
        verbose: o.verbose,
    };
    let cmd = o.positional.first().map(String::as_str);
    let is_port = cmd.is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()));
    if (!o.allow.is_empty() || o.reset_allow) && !is_port {
        return Err(AppError::Usage(
            "--allow and --reset-allow go with `authproxy-connector <port>`.".into(),
        ));
    }
    if (o.mcp || o.mcp_max.is_some() || o.mcp_new)
        && !matches!(cmd, Some("run" | "help" | "version"))
    {
        return Err(AppError::Usage(
            "--mcp goes with `authproxy-connector run`.".into(),
        ));
    }
    if !matches!(cmd, Some("help" | "version")) {
        deps.trust.configure(o.system_ca);
        if let Some(w) = deps.outbound.warning() {
            log::warn(&w);
        }
    }
    if (o.apps.is_some() || !o.app.is_empty())
        && !matches!(cmd, None | Some("run" | "help" | "version"))
    {
        return Err(AppError::Usage(
            "--apps and --app go with `authproxy-connector run`.".into(),
        ));
    }
    match cmd {
        None if has_key(&o).unwrap_or(false) || o.apps.is_some() || !o.app.is_empty() => {
            cmd_run(&o, None, &env, &http, deps)
        }
        None | Some("help") => {
            print!("{HELP}");
            Ok(exit::OK)
        }
        Some("version") => {
            println!(
                "authproxy-connector {} ({})",
                config::cli_version(),
                config::platform()
            );
            Ok(exit::OK)
        }
        Some("login") => cmd_login(&env, &http, deps),
        Some("logout") => cmd_logout(&env, &http),
        Some("run") => cmd_run(
            &o,
            o.positional.get(1).map(String::as_str),
            &env,
            &http,
            deps,
        ),
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => cmd_port(&o, p, &env, &http, deps),
        Some(other) => Err(AppError::Usage(format!(
            "Unknown command {:?}. See `authproxy-connector help`.",
            sanitize_terminal_text(other)
        ))),
    }
}

fn has_key(o: &Opts) -> Result<bool, AppError> {
    let env_name = o.key_env.as_deref().unwrap_or(api::DEFAULT_KEY_ENV);
    Ok(api::load_key(o.key_file.as_deref(), env_name)?.is_some())
}

fn run_config(o: &Opts, target: Option<Target>) -> Result<RunConfig, AppError> {
    let target = match target {
        Some(t) => t,
        None => {
            let raw = o
                .to
                .clone()
                .or_else(|| std::env::var("AUTHPROXY_CONNECTOR_TO").ok().filter(|s| !s.is_empty()))
                .ok_or_else(|| {
                    AppError::Usage(
                        "Where is your app? Pass --to http://localhost:3000 (or set AUTHPROXY_CONNECTOR_TO)."
                            .into(),
                    )
                })?;
            Target::parse(&raw).map_err(AppError::Usage)?
        }
    };
    if o.mcp && !o.command.is_empty() {
        return Err(AppError::Usage(
            "With --mcp, give a server's address (--to) or a program (after `--`), not both."
                .into(),
        ));
    }
    let mode = o.host_header.clone().or_else(|| {
        std::env::var("AUTHPROXY_CONNECTOR_HOST_HEADER")
            .ok()
            .filter(|s| !s.is_empty())
    });
    let host_mode = match mode.as_deref() {
        None | Some("rewrite") => HostMode::Rewrite,
        Some("preserve") => HostMode::Preserve,
        Some(other) => {
            return Err(AppError::Usage(format!(
                "--host-header must be rewrite or preserve, not {:?}",
                sanitize_terminal_text(other)
            )))
        }
    };
    if o.local_insecure_tls && !target.tls {
        log::warn("--local-insecure-tls has no effect on an http:// target.");
    }
    Ok(RunConfig {
        local: if o.mcp {
            Local::McpHttp(target, Default::default())
        } else {
            Local::Http(target)
        },
        host_mode,
        local_insecure_tls: o.local_insecure_tls,
        access_log: !o.quiet,
        max_streams: MAX_STREAMS_CAP,
        label: None,
        shown: Default::default(),
    })
}

/// `--mcp`: the program is found now, and started once by [`cmd_run`] before the tunnel opens.
fn mcp_bridge(o: &Opts, ctl: &Arc<Control>) -> Result<Arc<Bridge>, AppError> {
    if o.host_header.is_some() || o.local_insecure_tls {
        return Err(AppError::Usage(
            "--host-header and --local-insecure-tls are for an app that speaks HTTP, not for --mcp."
                .into(),
        ));
    }
    let max = match &o.mcp_max {
        None => mcp::DEFAULT_MAX_PROGRAMS,
        Some(n) => n
            .parse()
            .ok()
            .filter(|n| (1..=MAX_STREAMS_CAP as usize).contains(n))
            .ok_or_else(|| AppError::Usage("--mcp-max must be between 1 and 64.".into()))?,
    };
    let mut spec = CommandSpec::resolve(&o.command, std::env::var_os("PATH").as_deref())
        .map_err(AppError::Usage)?;
    spec.secret_env.extend(o.key_env.clone());
    Ok(Bridge::new(
        spec,
        max,
        mcp::Timing::default(),
        o.mcp_new || opted_in(std::env::var("AUTHPROXY_CONNECTOR_MCP_NEW").ok().as_deref()),
        ctl.clone(),
    ))
}

fn split_site(s: &str) -> Result<(String, String), AppError> {
    match s.split_once('/') {
        Some((org, site)) if !org.is_empty() && !site.is_empty() && !site.contains('/') => {
            Ok((org.to_string(), site.to_string()))
        }
        _ => Err(AppError::Usage(format!(
            "Expected <org>/<site>, got {:?}",
            sanitize_terminal_text(s)
        ))),
    }
}

fn cmd_run(
    o: &Opts,
    site: Option<&str>,
    env: &EnvConfig,
    http: &Http,
    deps: &Deps,
) -> Result<i32, AppError> {
    // Once: a pipe gives its key once. What is wrong with it is said below, after the options.
    let key_env = o.key_env.as_deref().unwrap_or(api::DEFAULT_KEY_ENV);
    let key = api::load_key(o.key_file.as_deref(), key_env);
    if let Some(code) = run_several(o, site, env, &key, deps)? {
        return Ok(code);
    }
    // With `--to`, the server speaks HTTP itself.
    let bridge = if o.mcp && o.to.is_none() {
        Some(mcp_bridge(o, &deps.ctl)?)
    } else if o.mcp_new {
        return Err(AppError::Usage(
            "--mcp-new goes with --mcp and a program.".into(),
        ));
    } else if o.mcp_max.is_some() {
        return Err(AppError::Usage(
            "--mcp-max goes with --mcp and a program.".into(),
        ));
    } else {
        None
    };
    let cfg = Arc::new(match &bridge {
        Some(b) => RunConfig {
            local: Local::Mcp(b.clone()),
            host_mode: HostMode::Rewrite,
            local_insecure_tls: false,
            access_log: !o.quiet,
            max_streams: MAX_STREAMS_CAP,
            label: None,
            shown: Default::default(),
        },
        None => run_config(o, None)?,
    });
    deps.trust.check()?;
    let credential = match key? {
        Some(key) => {
            if site.is_some() {
                log::info("Using the connector key; it names its own site.");
            }
            Credential::Key(key)
        }
        None => {
            let site = site.ok_or_else(|| {
                AppError::Usage(
                    "Which site? Run `authproxy-connector run <org>/<site>` after `authproxy-connector login`, or set AUTHPROXY_CONNECTOR_KEY to a connector key."
                        .into(),
                )
            })?;
            let (org, site) = split_site(site)?;
            // Fail fast without a sign-in (the connector's own, or the `authproxy` CLI's).
            session::api_bearer(http, env, (deps.now_ms)())?;
            Credential::Ticket { org, site }
        }
    };
    let Some(bridge) = bridge else {
        return Ok(supervise(env, credential, o.takeover, cfg, http, deps));
    };
    log::info(&format!(
        "Starting {} once, to check it (the first time, it may have to be downloaded)…",
        bridge.name()
    ));
    let checked = bridge.first_check();
    if deps.ctl.stopping() {
        return Ok(exit::OK);
    }
    match checked {
        Ok(server) => log::info(&format!("✓ {} answers MCP as \"{server}\".", bridge.name())),
        Err(why) => {
            return Err(AppError::Generic(format!(
                "{} doesn't work as an MCP server over stdio: {why}. Nothing is shared.",
                bridge.name()
            )))
        }
    }
    let code = supervise(env, credential, o.takeover, cfg, http, deps);
    bridge.shutdown();
    // One that ignored every request to stop.
    mcp::kill_all();
    match bridge.fatal() {
        Some(why) => Err(AppError::Generic(why)),
        None => Ok(code),
    }
}

/// Where the list of several apps is. Flags win over the environment.
fn apps_source(o: &Opts) -> Result<Option<Source>, AppError> {
    let var = |k: &str| std::env::var(k).ok().filter(|s| !s.trim().is_empty());
    match (&o.apps, o.app.is_empty()) {
        (Some(_), false) => Err(AppError::Usage("Give --apps or --app, not both.".into())),
        (Some(path), true) => Ok(Some(Source::File(path.clone()))),
        (None, false) => Ok(Some(Source::Fixed(o.app.join("\n")))),
        (None, true) => match (
            var("AUTHPROXY_CONNECTOR_APPS_FILE"),
            var("AUTHPROXY_CONNECTOR_APPS"),
        ) {
            (Some(_), Some(_)) => Err(AppError::Usage(
                "Set AUTHPROXY_CONNECTOR_APPS_FILE or AUTHPROXY_CONNECTOR_APPS, not both.".into(),
            )),
            (Some(path), None) => Ok(Some(Source::File(path))),
            (None, text) => Ok(text.map(Source::Fixed)),
        },
    }
}

/// `run --apps`: a connector that serves several apps. None: this is about one app, as always.
fn run_several(
    o: &Opts,
    site: Option<&str>,
    env: &EnvConfig,
    key: &Result<Option<String>, AppError>,
    deps: &Deps,
) -> Result<Option<i32>, AppError> {
    let key_env = o.key_env.as_deref().unwrap_or(api::DEFAULT_KEY_ENV);
    let key = match key {
        Ok(Some(k)) if api::is_connector_key(k) => k.clone(),
        other => {
            // A list left in the environment, even a wrong one, changes nothing for a key, or a sign-in, of one site.
            if o.apps.is_none() && o.app.is_empty() {
                return Ok(None);
            }
            return Err(AppError::Usage(if let Err(e) = other {
                e.to_string()
            } else if matches!(other, Ok(Some(_))) {
                "This key belongs to one site (`aptk1_`), and --apps needs the key of a connector (`aptk2_`), from the dashboard's Connectors page. For one site: authproxy-connector run --to http://localhost:3000".into()
            } else {
                format!("--apps needs a connector's key, from the dashboard's Connectors page, in {key_env} or --key-file.")
            }));
        }
    };
    let Some(source) = apps_source(o)? else {
        return Err(AppError::Usage(
            "This is the key of a connector that serves several apps. Say where each one runs: --apps <file> with lines such as `grafana = http://localhost:3000`, or --app grafana=http://localhost:3000. The dashboard's Connectors page shows the lines."
                .into(),
        ));
    };
    if site.is_some()
        || o.to.is_some()
        || o.mcp
        || o.mcp_max.is_some()
        || o.mcp_new
        || o.host_header.is_some()
        || o.local_insecure_tls
        || o.takeover
    {
        return Err(AppError::Usage(
            "With several apps, <org>/<site>, --to, --mcp and --takeover don't apply, and --host-header and --local-insecure-tls go after an app's address, on its line."
                .into(),
        ));
    }
    // A path that is wrong from the start is a mistake; one that disappears later is not (see `several`).
    source.read().map_err(AppError::Usage)?;
    deps.trust.check()?;
    Several {
        shared: Shared {
            env: env.clone(),
            key,
            access_log: !o.quiet,
            trust: deps.trust,
            outbound: deps.outbound,
        },
        source,
        ctl: deps.ctl.clone(),
    }
    .run()
}

fn supervise(
    env: &EnvConfig,
    credential: Credential,
    takeover: bool,
    cfg: Arc<RunConfig>,
    http: &Http,
    deps: &Deps,
) -> i32 {
    Supervisor {
        env: env.clone(),
        credential,
        takeover,
        cfg,
        ctl: deps.ctl.clone(),
        http,
        now_ms: deps.now_ms,
        trust: deps.trust,
        outbound: deps.outbound,
    }
    .run()
}

/// The project name for `<port>`: `--name`, else the current directory's name, trimmed; an empty
/// or whitespace-only one becomes `local-app` (as the CLI).
fn project_name(flag: Option<&str>, cwd: Option<&std::path::Path>) -> String {
    flag.map(str::to_string)
        .or_else(|| {
            cwd.and_then(|d| d.file_name())
                .map(|n| n.to_string_lossy().into_owned())
        })
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "local-app".into())
}

/// `authproxy-connector 3000`: the caller's site for this directory's project through
/// `sites_share` (ADR-063; created if needed, never a teammate's), with `--allow` applied, then
/// `run` to http://localhost:3000. Against a dashboard without `sites_share`, the 0.2.0 calls.
fn cmd_port(
    o: &Opts,
    port: &str,
    env: &EnvConfig,
    http: &Http,
    deps: &Deps,
) -> Result<i32, AppError> {
    let target = Target::parse(port).map_err(AppError::Usage)?;
    let cfg = Arc::new(run_config(o, Some(target.clone()))?);
    // Checked before any sign-in or call, with the server's rules (it checks again).
    let allow = share::parse_allow(&o.allow)?;
    deps.trust.check()?;
    if has_key(o)? {
        if !allow.is_empty() || o.reset_allow {
            return Err(AppError::Usage(
                "--allow and --reset-allow need a sign-in, not a connector key (a key only connects its site). Set who gets in from the dashboard, or unset the key.".into(),
            ));
        }
        let key_env = o.key_env.as_deref().unwrap_or(api::DEFAULT_KEY_ENV);
        let key = api::load_key(o.key_file.as_deref(), key_env)?.unwrap_or_default();
        if api::is_connector_key(&key) {
            return Err(AppError::Usage(format!(
                "This is the key of a connector that serves several apps, so a port alone doesn't say which one: authproxy-connector run --app <app>=http://localhost:{port}"
            )));
        }
        return Ok(supervise(
            env,
            Credential::Key(key),
            o.takeover,
            cfg,
            http,
            deps,
        ));
    }
    let org = match &o.org {
        Some(org) => org.clone(),
        None => {
            let orgs = session::with_bearer(http, env, (deps.now_ms)(), |bearer| {
                api::list_orgs(http, env, bearer)
            })?;
            match orgs.as_slice() {
                [(slug, _)] => slug.clone(),
                [] => return Err(AppError::Generic(
                    "You don't belong to any organization yet. Create one in the dashboard first."
                        .into(),
                )),
                many => {
                    let names: Vec<String> = many
                        .iter()
                        .map(|(s, _)| sanitize_terminal_text(s))
                        .collect();
                    return Err(AppError::Usage(format!(
                        "You belong to several organizations; pick one with --org ({}).",
                        names.join(", ")
                    )));
                }
            }
        }
    };
    let name = project_name(o.name.as_deref(), std::env::current_dir().ok().as_deref());
    let request = share::ShareRequest {
        org: &org,
        name: &name,
        local_hint: &target.origin(),
        allow: &allow,
        reset_allow: o.reset_allow,
    };
    let site = session::with_bearer(http, env, (deps.now_ms)(), |bearer| {
        share::port_site(http, env, bearer, &request)
    })?;
    for line in share::summary(&org, &name, &site) {
        log::info(&line);
    }
    let slug = site.slug().to_string();
    Ok(supervise(
        env,
        Credential::Ticket { org, site: slug },
        o.takeover,
        cfg,
        http,
        deps,
    ))
}

fn cmd_login(env: &EnvConfig, http: &Http, deps: &Deps) -> Result<i32, AppError> {
    deps.trust.check()?;
    let existing = store::load_credentials(&env.name);
    let mut client_id = match existing.as_ref().map(|c| c.client_id.clone()) {
        Some(id) => id,
        None => oauth::register_device_client(http, env)?.client_id,
    };
    let device = oauth::request_device_authorization(http, env, &client_id, LOGIN_SCOPE)?;
    println!();
    println!("To sign in, open this URL in your browser and enter the code:");
    println!();
    println!("    {}", sanitize_terminal_text(&device.verification_uri));
    println!();
    println!("    Code: {}", sanitize_terminal_text(&device.user_code));
    if let Some(complete) = &device.verification_uri_complete {
        println!();
        println!("  Or open directly: {}", sanitize_terminal_text(complete));
    }
    println!();
    eprintln!("Waiting for approval…");
    let tick = || eprintln!("  …still waiting");
    let hooks = PollHooks {
        sleep: deps.sleep,
        now_ms: deps.now_ms,
        on_tick: &tick,
    };
    let token = match oauth::poll_for_token(http, env, &client_id, &device, &hooks) {
        Ok(t) => t,
        Err(e) if e.oauth_code() == Some("invalid_grant") => {
            let client = oauth::register_device_client(http, env)?;
            let fresh =
                oauth::request_device_authorization(http, env, &client.client_id, LOGIN_SCOPE)?;
            println!(
                "Code: {} at {}",
                sanitize_terminal_text(&fresh.user_code),
                sanitize_terminal_text(&fresh.verification_uri)
            );
            let t = oauth::poll_for_token(http, env, &client.client_id, &fresh, &hooks)?;
            client_id = client.client_id;
            t
        }
        Err(e) => return Err(e),
    };
    let creds = Credentials {
        client_id,
        access_token: token.access_token,
        refresh_token: token.refresh_token,
        scope: if token.scope.is_empty() {
            LOGIN_SCOPE.into()
        } else {
            token.scope
        },
        expires_at: ((deps.now_ms)() + (token.expires_in as i128) * 1000) as i64,
        resource: env.resource.clone(),
        as_base: env.as_base.clone(),
        api_base: env.api_base.clone(),
    };
    store::save_credentials(&env.name, &creds).map_err(AppError::from)?;
    println!();
    println!("Logged in to {} ({}).", env.name.as_str(), env.api_base);
    if creds.refresh_token.is_none() {
        eprintln!("Note: no refresh token was issued; log in again when the session expires.");
    }
    Ok(exit::OK)
}

fn cmd_logout(env: &EnvConfig, http: &Http) -> Result<i32, AppError> {
    let Some(creds) = store::clear_credentials(&env.name).map_err(AppError::from)? else {
        println!("Not logged in to {}.", env.name.as_str());
        return Ok(exit::OK);
    };
    if let Some(rt) = &creds.refresh_token {
        oauth::revoke_token(http, env, &creds.client_id, rt);
    }
    oauth::revoke_token(http, env, &creds.client_id, &creds.access_token);
    println!("Logged out of {}.", env.name.as_str());
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn several_apps_from_flags() {
        let p = |a: &[&str]| parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let _guard = crate::testutil::env_lock();
        let o = p(&["run", "--app", "a=3000", "--app=server/b=http://h:1"]);
        let Some(Source::Fixed(text)) = apps_source(&o).unwrap() else {
            panic!()
        };
        assert_eq!(crate::apps::parse(&text).apps.len(), 2);
        assert_eq!(
            apps_source(&p(&["run", "--apps", "f"])).unwrap(),
            Some(Source::File("f".into()))
        );
        assert!(apps_source(&p(&["run", "--apps", "f", "--app", "a=1"])).is_err());
        assert_eq!(apps_source(&p(&["run", "--to", "3000"])).unwrap(), None);
    }

    #[test]
    fn parses_run_flags() {
        let o = parse(&args(
            "run acme/app --to=http://localhost:3000 --host-header preserve --takeover -q",
        ))
        .unwrap();
        assert_eq!(o.positional, vec!["run", "acme/app"]);
        assert_eq!(o.to.as_deref(), Some("http://localhost:3000"));
        assert_eq!(o.host_header.as_deref(), Some("preserve"));
        assert!(o.takeover && o.quiet);
    }

    #[test]
    fn refuses_credentials_in_argv() {
        for a in [
            "--key aptk1_x",
            "--key=aptk1_x",
            "--token x",
            "--ticket=apt1.x",
        ] {
            assert!(matches!(parse(&args(a)), Err(AppError::Usage(m)) if m.contains("never")));
        }
        assert!(parse(&args("--bogus")).is_err());
        assert!(parse(&args("run --to")).is_err());
    }

    #[test]
    fn parses_mcp() {
        // What follows `--` is the program's, whatever it looks like.
        let o = parse(&args(
            "run acme/notes --mcp --mcp-max 3 -q -- npx -y server --key x --mcp-max=9 -- z",
        ))
        .unwrap();
        assert!(o.mcp && o.quiet);
        assert_eq!(o.positional, vec!["run", "acme/notes"]);
        assert_eq!(o.mcp_max.as_deref(), Some("3"));
        assert_eq!(o.command, args("npx -y server --key x --mcp-max=9 -- z"));
        assert!(parse(&args("run acme/notes -- npx")).is_err());
        assert!(parse(&args("run acme/notes --mcp=npx")).is_err());

        let bridge = |s: &str| mcp_bridge(&parse(&args(s)).unwrap(), &Control::new());
        let exe = std::env::current_exe().unwrap();
        let mut ok = parse(&args("run --mcp --key-env MY_KEY")).unwrap();
        ok.command = vec![exe.display().to_string()];
        assert!(mcp_bridge(&ok, &Control::new()).is_ok());
        for bad in ["0", "65", "x", "-1"] {
            ok.mcp_max = Some(bad.into());
            assert!(mcp_bridge(&ok, &Control::new()).is_err(), "{bad}");
        }
        assert!(bridge("run --mcp").is_err(), "no program");
        assert!(parse(&args("run --mcp --mcp-new -- x")).unwrap().mcp_new);
        assert!(bridge("run --mcp -- no-such-program-here").is_err());
        let http = |s: &str| run_config(&parse(&args(s)).unwrap(), None);
        assert!(http("run --mcp --to http://localhost:1 -- x").is_err());
        let c = http("run --mcp --to http://localhost:1").unwrap();
        assert!(matches!(c.local, Local::McpHttp(..)));
        // The CLI looks for this before it creates a site.
        assert!(HELP.contains("--mcp"));
    }

    #[test]
    fn parses_allow_flags() {
        let o = parse(&args(
            "3000 --allow a@x.com,@y.com --allow=b@z.io --reset-allow",
        ))
        .unwrap();
        assert_eq!(o.positional, vec!["3000"]);
        assert_eq!(o.allow, vec!["a@x.com,@y.com", "b@z.io"]);
        assert!(o.reset_allow);
        assert!(parse(&args("3000 --allow")).is_err());
        for a in ["3000 --reset-allow=false", "3000 --reset-allow=true"] {
            assert!(matches!(parse(&args(a)), Err(AppError::Usage(m)) if m.contains("no value")));
        }
    }

    #[test]
    fn project_names() {
        let cwd = std::path::Path::new("/home/sam/My App");
        assert_eq!(project_name(None, Some(cwd)), "My App");
        assert_eq!(project_name(Some("  demo  "), Some(cwd)), "demo");
        assert_eq!(project_name(Some("   "), Some(cwd)), "local-app");
        assert_eq!(
            project_name(None, Some(std::path::Path::new("/"))),
            "local-app"
        );
        assert_eq!(project_name(None, None), "local-app");
        let long = "x".repeat(150);
        assert_eq!(
            project_name(Some(&long), None),
            long,
            "sent as is, as the CLI"
        );
    }

    #[test]
    fn allow_only_with_a_port() {
        let deps_transport =
            |_: &crate::httpcore::HttpRequest| -> std::io::Result<crate::httpcore::HttpResponse> {
                panic!("no call expected")
            };
        let deps = Deps {
            transport: &deps_transport,
            sleep: &|_| {},
            now_ms: &|| 0,
            ctl: Control::new(),
            trust: &Trust::new(),
            outbound: &Outbound::direct(),
        };
        for a in [
            "run acme/x --to http://h --allow a@b.com",
            "login --reset-allow",
        ] {
            assert!(
                matches!(dispatch(&args(a), &deps), Err(AppError::Usage(m)) if m.contains("<port>"))
            );
        }
        // Refused locally, before any sign-in or call (the transport panics). Coded refusals exit 1,
        // like the server's and the CLI's; flag misuse stays a usage error (2).
        assert!(
            matches!(dispatch(&args("3000 --allow @gmail.com"), &deps), Err(AppError::Generic(m)) if m.contains("public mail"))
        );
        assert_eq!(run(&args("3000 --allow @gmail.com"), &deps), exit::ERROR);
        assert_eq!(run(&args("3000 --allow *"), &deps), exit::ERROR);
        assert_eq!(run(&args("3000 --allow nodot"), &deps), exit::ERROR);
        assert_eq!(run(&args("login --allow a@b.com"), &deps), exit::USAGE);
        assert_eq!(run(&args("3000 --reset-allow=false"), &deps), exit::USAGE);
    }

    #[test]
    fn a_refused_site_exits_3_whoever_asks() {
        let _g = crate::testutil::env_lock();
        crate::testutil::with_temp_config_dir(|_| {
            let env = config::resolve_env(false).unwrap();
            store::save_credentials(
                &env.name,
                &store::Credentials {
                    client_id: "c".into(),
                    access_token: "t".into(),
                    refresh_token: None,
                    scope: "dashboard:write".into(),
                    expires_at: 3_600_000,
                    resource: env.resource,
                    as_base: env.as_base,
                    api_base: env.api_base,
                },
            )
            .unwrap();
            for (status, body, code) in [
                (403, r#"{"message":"Forbidden"}"#, exit::REFUSED),
                (404, r#"{"message":"Site not found"}"#, exit::REFUSED),
                (403, "<h1>Blocked</h1>", exit::ERROR),
            ] {
                let transport =
                    move |_: &crate::httpcore::HttpRequest| -> std::io::Result<crate::httpcore::HttpResponse> {
                        Ok(crate::httpcore::HttpResponse { status, body: body.into(), headers: Vec::new() })
                    };
                let deps = Deps {
                    transport: &transport,
                    sleep: &|_| {},
                    now_ms: &|| 0,
                    ctl: Control::new(),
                    trust: &Trust::new(),
                    outbound: &Outbound::direct(),
                };
                assert_eq!(
                    run(&args("run acme/app --to http://localhost:1"), &deps),
                    code,
                    "{status} {body}"
                );
            }
        });
    }

    #[test]
    fn system_ca_flag_and_a_broken_ca_file() {
        assert!(parse(&args("run --system-ca")).unwrap().system_ca);
        assert!(
            matches!(parse(&args("run --system-ca=false")), Err(AppError::Usage(m)) if m.contains("no value"))
        );
        let _g = crate::testutil::env_lock();
        let before = std::env::var_os("SSL_CERT_FILE");
        std::env::set_var("SSL_CERT_FILE", "/nonexistent/corp.pem");
        let deps = Deps {
            transport: &|_| panic!("no call expected"),
            sleep: &|_| {},
            now_ms: &|| 0,
            ctl: Control::new(),
            trust: &Trust::new(),
            outbound: &Outbound::direct(),
        };
        // Before any connection, for every command that makes one.
        for a in [
            "run acme/x --to http://h --system-ca",
            "3000 --system-ca",
            "login --system-ca",
        ] {
            let r = dispatch(&args(a), &deps);
            assert!(
                matches!(r, Err(AppError::Usage(m)) if m.contains("/nonexistent/corp.pem")),
                "{a}"
            );
        }
        match before {
            Some(v) => std::env::set_var("SSL_CERT_FILE", v),
            None => std::env::remove_var("SSL_CERT_FILE"),
        }
    }

    #[test]
    fn site_specs() {
        assert_eq!(
            split_site("acme/app").unwrap(),
            ("acme".into(), "app".into())
        );
        assert!(split_site("acme").is_err());
        assert!(split_site("a/b/c").is_err());
        assert!(split_site("/b").is_err());
    }

    #[test]
    fn run_config_modes() {
        let _g = crate::testutil::env_lock();
        std::env::remove_var("AUTHPROXY_CONNECTOR_TO");
        std::env::remove_var("AUTHPROXY_CONNECTOR_HOST_HEADER");
        let o = parse(&args("run --to http://localhost:3000")).unwrap();
        let c = run_config(&o, None).unwrap();
        assert_eq!(c.host_mode, HostMode::Rewrite);
        assert_eq!(c.local.to_string(), "http://localhost:3000");
        let o = parse(&args("run --to http://x --host-header sideways")).unwrap();
        assert!(run_config(&o, None).is_err());
        let o = parse(&args("run")).unwrap();
        assert!(matches!(run_config(&o, None), Err(AppError::Usage(_))));
        std::env::set_var("AUTHPROXY_CONNECTOR_TO", "http://app:8080");
        std::env::set_var("AUTHPROXY_CONNECTOR_HOST_HEADER", "preserve");
        let c = run_config(&o, None).unwrap();
        assert_eq!(c.local.to_string(), "http://app:8080");
        assert_eq!(c.host_mode, HostMode::Preserve);
        std::env::remove_var("AUTHPROXY_CONNECTOR_TO");
        std::env::remove_var("AUTHPROXY_CONNECTOR_HOST_HEADER");
    }
}
