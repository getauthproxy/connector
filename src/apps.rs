//! Several apps on one connector: the list on this machine that says where each app runs.
//!
//! ```text
//! # The app's name in AuthProxy, and where it runs on this machine.
//! grafana        = http://localhost:3000
//! n8n            = http://localhost:5678 --host-header preserve
//! server/observe = http://observe:8000
//! ```
//!
//! AuthProxy says WHICH apps this connector serves; only this list says WHERE they run. An address never
//! comes from AuthProxy, and none is sent there. A bad line costs its own app, never the others.

use crate::http1::Target;
use crate::protocol::sanitize_terminal_text;
use crate::tunnel::HostMode;

/// More than any organization may have; a longer list is a wrong file.
pub const MAX_APPS: usize = 200;
const MAX_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct App {
    pub name: String,
    pub target: Target,
    pub host_mode: HostMode,
    pub local_insecure_tls: bool,
}

#[derive(Debug, Default, PartialEq)]
pub struct List {
    pub apps: Vec<App>,
    /// One sentence per line that was left out.
    pub problems: Vec<String>,
}

impl List {
    pub fn get(&self, name: &str) -> Option<&App> {
        self.apps.iter().find(|a| a.name == name)
    }
}

/// Where the list comes from.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    /// `--apps <file>`: read again while the connector runs.
    File(String),
    /// `--app …` or AUTHPROXY_CONNECTOR_APPS: fixed until the next start.
    Fixed(String),
}

impl Source {
    pub fn read(&self) -> Result<List, String> {
        let path = match self {
            Source::Fixed(text) => return Ok(parse(text)),
            Source::File(path) => path,
        };
        let size = std::fs::metadata(path)
            .map_err(|e| format!("Can't read the list of apps {path}: {e}"))?;
        if size.len() > MAX_FILE_BYTES {
            return Err(format!("{path} is too large to be a list of apps."));
        }
        std::fs::read_to_string(path)
            .map(|t| parse(&t))
            .map_err(|e| format!("Can't read the list of apps {path}: {e}"))
    }

    /// Where a person adds a line.
    pub fn place(&self) -> String {
        match self {
            Source::File(path) => format!("to {path}"),
            Source::Fixed(_) => "with --app, and start the connector again".into(),
        }
    }
}

/// A site's short name, or `server/` and the short name of an MCP server or API.
pub fn is_name(name: &str) -> bool {
    let slug = name.strip_prefix("server/").unwrap_or(name);
    (1..=100).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// One app per line, or several on a line separated by `;` (for an environment variable).
pub fn parse(text: &str) -> List {
    let mut list = List::default();
    for (n, raw) in text.lines().enumerate() {
        for part in raw.split(';') {
            // `#` starts a comment at the start of a line or after a space.
            let part = match part.find('#') {
                Some(i) if part[..i].is_empty() || part[..i].ends_with(char::is_whitespace) => {
                    &part[..i]
                }
                _ => part,
            };
            if part.trim().is_empty() {
                continue;
            }
            match parse_line(part) {
                Ok(app) if list.get(&app.name).is_some() => list.problems.push(format!(
                    "Line {}: {} is there twice; the first line counts.",
                    n + 1,
                    app.name
                )),
                Ok(_) if list.apps.len() >= MAX_APPS => {
                    list.problems
                        .push(format!("More than {MAX_APPS} apps; the rest is left out."));
                    return list;
                }
                Ok(app) => list.apps.push(app),
                Err(why) => list
                    .problems
                    .push(format!("Line {} is left out: {why}", n + 1)),
            }
        }
    }
    list
}

fn parse_line(line: &str) -> Result<App, String> {
    let shown = |s: &str| sanitize_terminal_text(&s.chars().take(80).collect::<String>());
    let (name, rest) = line
        .split_once('=')
        .ok_or("expected <app> = http://localhost:3000")?;
    let name = name.trim();
    if !is_name(name) {
        return Err(format!(
            "{:?} isn't an app's name. Copy the line from the connector's page in the dashboard.",
            shown(name)
        ));
    }
    let mut words = rest.split_whitespace();
    let raw = words
        .next()
        .ok_or_else(|| format!("{name} has no address"))?;
    let target = Target::parse(raw).map_err(|e| sanitize_terminal_text(&e))?;
    if !target.host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{name}'s address has a character that no host name has"
        ));
    }
    let mut app = App {
        name: name.to_string(),
        target,
        host_mode: HostMode::Rewrite,
        local_insecure_tls: false,
    };
    while let Some(w) = words.next() {
        let (flag, inline) = match w.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (w, None),
        };
        match flag {
            "--host-header" => match inline.or_else(|| words.next()) {
                Some("rewrite") => app.host_mode = HostMode::Rewrite,
                Some("preserve") => app.host_mode = HostMode::Preserve,
                _ => return Err("--host-header must be rewrite or preserve".into()),
            },
            "--local-insecure-tls" if inline.is_none() => app.local_insecure_tls = true,
            other => return Err(format!("{:?} isn't an option of an app", shown(other))),
        }
    }
    Ok(app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_names_addresses_and_options() {
        let l = parse(
            "# my apps\n\ngrafana = http://localhost:3000   # the dashboards\nwiki=8080\nserver/observe = https://observe:8443 --host-header preserve --local-insecure-tls\nn8n = http://n8n:5678 --host-header=preserve\n",
        );
        assert_eq!(l.problems, Vec::<String>::new());
        let origin = |n: &str| l.get(n).unwrap().target.origin();
        assert_eq!(origin("grafana"), "http://localhost:3000");
        assert_eq!(origin("wiki"), "http://localhost:8080");
        assert_eq!(origin("server/observe"), "https://observe:8443");
        let observe = l.get("server/observe").unwrap();
        assert!(observe.local_insecure_tls && observe.host_mode == HostMode::Preserve);
        assert_eq!(l.get("n8n").unwrap().host_mode, HostMode::Preserve);
        assert_eq!(l.get("grafana").unwrap().host_mode, HostMode::Rewrite);
    }

    #[test]
    fn one_line_for_an_environment_variable() {
        let l = parse("grafana=http://localhost:3000; wiki = 8080 ;");
        assert_eq!(l.apps.len(), 2);
        assert!(l.problems.is_empty());
    }

    #[test]
    fn a_bad_line_costs_only_itself() {
        let l = parse(
            "grafana\nWiki = 8080\na/b = 1\nnas =\nx = http://h/path\ny = http://u:p@h\nz = 3000 --to 1\nq = 3000 --host-header x\ngood = 3000\ngood = 4000\n",
        );
        assert_eq!(l.apps.len(), 1);
        assert_eq!(l.get("good").unwrap().target.port, 3000);
        assert_eq!(l.problems.len(), 9);
        assert!(
            l.problems[0].starts_with("Line 1 is left out"),
            "{:?}",
            l.problems[0]
        );
        assert!(l.problems[8].contains("twice"));
    }

    #[test]
    fn nothing_from_the_file_reaches_the_terminal_raw() {
        let l = parse("a\u{1b}[2Jb = 3000\nx = http://\u{1b}[2J/\n");
        assert_eq!(l.problems.len(), 2);
        assert!(
            l.problems.iter().all(|p| !p.contains('\u{1b}')),
            "{:?}",
            l.problems
        );
    }

    #[test]
    fn an_endless_list_ends() {
        let text: String = (0..500).map(|i| format!("a{i} = 3000\n")).collect();
        let l = parse(&text);
        assert_eq!((l.apps.len(), l.problems.len()), (MAX_APPS, 1));
    }

    #[test]
    fn a_missing_or_huge_file_is_an_error() {
        crate::testutil::with_temp_config_dir(|dir| {
            let path = dir.join("apps").to_string_lossy().into_owned();
            assert!(Source::File(path.clone()).read().is_err());
            std::fs::write(&path, "wiki = 8080\n").unwrap();
            assert_eq!(Source::File(path.clone()).read().unwrap().apps.len(), 1);
            std::fs::write(&path, vec![b'\n'; 300 * 1024]).unwrap();
            assert!(Source::File(path).read().is_err());
        });
    }
}
