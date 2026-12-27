# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0](https://github.com/getauthproxy/connector/compare/v0.7.0...v0.8.0) - 2026-12-27

### Added

- several apps with one connector (--apps) ([#37](https://github.com/getauthproxy/connector/pull/37))

## [0.7.0](https://github.com/getauthproxy/connector/compare/v0.6.1...v0.7.0) - 2026-12-27

### Added

- `--mcp-new` (or `AUTHPROXY_CONNECTOR_MCP_NEW=1`), with `--mcp -- <program>`, serves apps that speak only MCP 2026-07-28 ([#35](https://github.com/getauthproxy/connector/pull/35)).
  Your program doesn't have to know that version. It is off by default, because that version doesn't say which conversation a request belongs to: **all conversations of one
  person in one app then share a program**, and what it remembers. Two people never share one. Without the option nothing changes, and the connector tells you when such an app
  was refused.
- An MCP server that speaks only 2026-07-28 can be served, without the option. Apps that speak only older versions can't use it.

## [0.6.1](https://github.com/getauthproxy/connector/compare/v0.6.0...v0.6.1) - 2026-12-26

### Fixed

- pass on the length of a response, so that a cut download is noticed ([#34](https://github.com/getauthproxy/connector/pull/34))
- exit with 3 when AuthProxy refuses the site ([#31](https://github.com/getauthproxy/connector/pull/31))
- refresh a refused login, and say what was refused ([#30](https://github.com/getauthproxy/connector/pull/30))

### Other

- publish a release only once the macOS installer check has passed ([#33](https://github.com/getauthproxy/connector/pull/33))

## [0.6.0](https://github.com/getauthproxy/connector/compare/v0.5.0...v0.6.0) - 2026-12-26

### Added

- `--mcp -- <program>` serves an MCP server that speaks stdio, at `/mcp` of a site of type MCP ([#20](https://github.com/getauthproxy/connector/pull/20)):
  `authproxy-connector run <org>/<site> --mcp -- npx -y some-mcp-server`. Each session gets its own program, no port is opened, and a request without a signed-in caller
  starts nothing. **Whoever may sign in to the site can use everything the program can do**, with your rights and your files: give a file server one folder, never your home
  directory.
  Folders that a client announces (MCP roots) never reach the program: only the ones in your command are open
  ([#27](https://github.com/getauthproxy/connector/pull/27)).
- `--to <url> --mcp` does the same for an MCP server that speaks HTTP ([#28](https://github.com/getauthproxy/connector/pull/28)). Without `--mcp`, such a server
  gets a client's folders as before; the reference file server then opens them unless you start it with `--confine-roots`.

### Fixed

- A connection that dies without being closed (another Wi-Fi, a laptop that slept) is noticed within about 35 seconds instead of up to 95, and the connector reconnects
  ([#24](https://github.com/getauthproxy/connector/pull/24)). Just after a large upload it can take longer, so that a slow link isn't cut.
- Redirects that Remix, Inertia and htmx send in a header of their own lead to your site, not to your app's local address
  ([#26](https://github.com/getauthproxy/connector/pull/26)).
- After `authproxy share stop` in another terminal, the last line of the share says so first, instead of blaming a revoked key
  ([#29](https://github.com/getauthproxy/connector/pull/29)).

## [0.5.0](https://github.com/getauthproxy/connector/compare/v0.4.0...v0.5.0) - 2026-12-26

### Before you update

- **If `HTTPS_PROXY` or `ALL_PROXY` is set, the connector now uses it** for its connection to AuthProxy, except for the hosts in `NO_PROXY`
  ([#19](https://github.com/getauthproxy/connector/pull/19)). Until now it always connected directly. Your local app is never reached through a proxy.
- **Your app sees its own local address more consistently** on forms, `fetch` calls and WebSockets from your site's pages
  ([#21](https://github.com/getauthproxy/connector/pull/21)): `X-Forwarded-Host` now names the local app there, as `Host` and `Origin` already did. If
  your app builds full links from it while it answers a form, run the connector with `--host-header preserve`.

### Added

- `--system-ca`, for networks that re-sign TLS, and connection errors that name their cause ([#16](https://github.com/getauthproxy/connector/pull/16)).
- When your app refuses a form (403 or 422), the connector says once that `--host-header preserve` may help ([#21](https://github.com/getauthproxy/connector/pull/21)).

### Fixed

- Next.js server actions, Auth.js in Next.js and n8n's live updates work without an option ([#21](https://github.com/getauthproxy/connector/pull/21), [#22](https://github.com/getauthproxy/connector/pull/22)). Rails, SvelteKit, Sinatra, Open WebUI, and Django with
  `SECURE_PROXY_SSL_HEADER` still need `--host-header preserve`.
- A redirect from your app to its local address now leads to your site ([#21](https://github.com/getauthproxy/connector/pull/21)).
- The connector keeps retrying when a proxy, not AuthProxy, refuses the connection ([#17](https://github.com/getauthproxy/connector/pull/17)).

## [0.4.0](https://github.com/getauthproxy/connector/compare/v0.3.0...v0.4.0) - 2026-12-19

### Added

- authproxy-connector update and an update notice from WELCOME ([#14](https://github.com/getauthproxy/connector/pull/14))

## [0.3.0](https://github.com/getauthproxy/connector/compare/v0.2.0...v0.3.0) - 2026-12-19

### Added

- <port> through sites_share, with --allow and --reset-allow ([#12](https://github.com/getauthproxy/connector/pull/12))

### Added

- `authproxy-connector <port>` takes `--allow <list>` (emails and `@domain` entries added to who
  may sign in; comma-separated, repeatable) and `--reset-allow` (the list becomes you plus this
  run's `--allow`), with the same meaning as `authproxy share`. `*` and public mail domains are
  refused, as AuthProxy does.

### Changed

- `authproxy-connector <port>` gets its site from `sites_share` (`POST /api/<org>/shares`,
  ADR-063) instead of `sites_list` + `sites_create`: the same site and URL as `authproxy share`,
  and only a tunnel site **you** created is reused. A teammate's site with the same slug or name is
  no longer picked up; you get your own (`<slug>-<suffix>`), with a one-line notice. Against a
  dashboard without `sites_share` (404) the 0.2.0 calls are used; both paths are kept until at
  least 2027-06-30.
- `authproxy-connector <port>` now writes to a site it reuses, as `authproxy share` does (0.2.0
  never did): it turns a disabled site back on, including one an admin turned off, and puts you
  back on the site's own allow list if you were removed from it. The connector says so when it
  happens.
- `<port>` exits 3 (not 1) when AuthProxy refuses the request (HTTP 403: your role or your
  sign-in's scope).

## [0.2.0](https://github.com/getauthproxy/connector/compare/v0.1.1...v0.2.0) - 2026-12-18

### Added

- WebSockets through the tunnel (ADR-052, protocol feature `ws`): the connector offers `ws` with a
  per-connection keepalive token (`ka:<k>` / `ka-ok:<k>`), opens each WebSocket to the `--to`
  target with its own RFC 6455 handshake, and pumps messages both ways under flow control. Needs
  AuthProxy with `TUNNEL_WS` on; with an older relay nothing changes. ([#10](https://github.com/getauthproxy/connector/pull/10))

### Changed

- The connector paces the frames it sends below the relay's frame rate (from WELCOME), so a chatty
  app slows down instead of getting the whole connection closed. A page load still goes out at once.
  ([#10](https://github.com/getauthproxy/connector/pull/10))

## [0.1.1](https://github.com/getauthproxy/connector/compare/v0.1.0...v0.1.1) - 2026-12-06

### Fixed

- keep reconnecting after a protocol error the connector detects itself ([#8](https://github.com/getauthproxy/connector/pull/8))

## [0.1.0](https://github.com/getauthproxy/connector/releases/tag/v0.1.0) - 2026-12-01

### Added

- reuse the authproxy CLI's sign-in, read-only ([#2](https://github.com/getauthproxy/connector/pull/2))
- initial open-source release of authproxy-connector

### Fixed

- Free-tier launch limits in the protocol tables (64 streams, 6 h) ([#6](https://github.com/getauthproxy/connector/pull/6))
- name every cause of close 4004 ([#5](https://github.com/getauthproxy/connector/pull/5))
- TLS buffer limits, keepalive under load, transient retries ([#1](https://github.com/getauthproxy/connector/pull/1))

### Other

- make the macOS jobs best effort on pull requests ([#4](https://github.com/getauthproxy/connector/pull/4))
- minor bump for features in 0.x; pin getauthproxy/.github v1.0.2 ([#3](https://github.com/getauthproxy/connector/pull/3))
