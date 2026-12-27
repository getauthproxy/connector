# authproxy-connector

[![CI](https://github.com/getauthproxy/connector/actions/workflows/ci.yml/badge.svg)](https://github.com/getauthproxy/connector/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/getauthproxy/connector/badge)](https://scorecard.dev/viewer/?uri=github.com/getauthproxy/connector)

The connector for **AuthProxy Tunnel**. [AuthProxy](https://authproxy.app) is an edge
authentication proxy: it adds Google, GitHub, Microsoft or OIDC sign-in in front of any backend,
MCP server or API, without changing the backend's code. With a tunnel, that backend can run on
your laptop, a home server, a LAN box or a container network with no public URL and no inbound
port.

`authproxy-connector` runs next to your app. It opens one outbound WebSocket to AuthProxy's relay
and serves each signed-in request the relay sends it from your app over HTTP/1.1. Unauthenticated
traffic is refused at AuthProxy's edge and never reaches the connector.

```
browser ──https──▶ AuthProxy (sign-in, access rules) ──relay──▶ authproxy-connector ──http──▶ your app
                                               (outbound WebSocket, opened by the connector)
```

Product documentation: **<https://authproxy.app/docs/tunnel>**.

## Quick start

On a laptop, with your browser at hand:

```bash
authproxy-connector login                                  # once (skip it if you use the authproxy CLI)
authproxy-connector run acme/my-app --to http://localhost:3000
```

Already signed in with the [AuthProxy CLI](https://github.com/getauthproxy/cli)? The connector uses
that session too (see [Credentials](#credentials)), so `authproxy-connector run …` works straight away.

```
12:04:31 ✓ https://my-app-x7k.on.authproxy.app → http://localhost:3000
12:04:31   Press Ctrl-C to stop.
12:04:40 GET /dashboard → 200 · 18 ms · 4.2 kB
```

Or let it create **your** site for the current directory's project (the same site and URL as
[`authproxy share 3000`](https://authproxy.app/docs/share)), and say who else may sign in:

```bash
authproxy-connector 3000
authproxy-connector 3000 --allow alice@client.com,@myteam.com
```

See [`<port>`: your site for this project](#port-your-site-for-this-project).

On a server or in a container, with a **connector key** (create one in the site's Tunnel panel):

```bash
export AUTHPROXY_CONNECTOR_KEY=aptk1_…      # never on the command line
authproxy-connector run --to http://localhost:3000
```

The key names its site, so no `<org>/<site>` is needed. The connector reconnects by itself after
network loss, sleep, or a relay restart, and stops cleanly on Ctrl-C or SIGTERM.

## Install

### Installer script

Linux and macOS:

```bash
curl -fsSL https://github.com/getauthproxy/connector/releases/latest/download/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://github.com/getauthproxy/connector/releases/latest/download/install.ps1 | iex
```

Both download the archive for your platform from the latest release, check it against
`SHA256SUMS`, and install `authproxy-connector` into `~/.local/bin` (Windows:
`%LOCALAPPDATA%\Programs\authproxy-connector\bin`, added to your user `PATH`). Set
`AUTHPROXY_CONNECTOR_VERSION` to pin a version and `AUTHPROXY_CONNECTOR_INSTALL_DIR` to change the
directory. Read the script first if you prefer: [`install.sh`](install.sh) /
[`install.ps1`](install.ps1).

### Homebrew

macOS and Linux:

```bash
brew install getauthproxy/tap/authproxy-connector
```

### Release archives

Each [release](https://github.com/getauthproxy/connector/releases) has an archive per platform (and
the bare binary, which `update` downloads), a `SHA256SUMS` file, and a signed build-provenance attestation for every file.

| Platform | Archive |
|----------|---------|
| Linux x86_64 (static, musl) | `authproxy-connector-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 (static, musl) | `authproxy-connector-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple silicon | `authproxy-connector-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `authproxy-connector-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `authproxy-connector-x86_64-pc-windows-msvc.zip` |

```bash
TARGET=x86_64-unknown-linux-musl
BASE=https://github.com/getauthproxy/connector/releases/latest/download
curl -fsSLO "$BASE/authproxy-connector-$TARGET.tar.gz"
curl -fsSLO "$BASE/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "authproxy-connector-$TARGET.tar.gz"
```

To check that an archive was built from this repository by its release workflow:

```bash
gh attestation verify "authproxy-connector-$TARGET.tar.gz" --repo getauthproxy/connector \
  --signer-workflow getauthproxy/.github/.github/workflows/rust-release-publish.yml
```

The attestation is signed by the shared, reusable release workflow in
[getauthproxy/.github](https://github.com/getauthproxy/.github), so `--repo` alone is not enough:
`--signer-workflow` names that workflow, and `--repo` checks the source repository. Every file in
`SHA256SUMS` is attested, including the installers.

The Linux binaries are fully static: no libc, no OpenSSL, and no CA bundle needed (Mozilla's roots
are compiled in; see [Networks that re-sign TLS](#networks-that-re-sign-tls)).

### Container image

`ghcr.io/getauthproxy/connector`, for linux/amd64 and linux/arm64. It is `FROM scratch` with only
the static binary, runs as an unprivileged user (65532), and is signed with cosign (keyless), with
SBOM and SLSA provenance attestations. Tags: `X.Y.Z`, `X.Y`, `X`, `latest` for releases, and
`edge` for the latest `main`. Each release's notes give the image digest.

```bash
docker run -d --restart unless-stopped -e AUTHPROXY_CONNECTOR_KEY=… \
  ghcr.io/getauthproxy/connector run acme/my-app --to http://my-app:3000
```

The site's Tunnel panel in the dashboard prints this line for your site. Use the
app's service or container name as the target (inside a container, `localhost` is the container
itself; `http://host.docker.internal:3000` reaches an app on the host). The key names its site, so
`acme/my-app` is informational there. Everything can also come from the environment
(`AUTHPROXY_CONNECTOR_TO`), and the key from a file (`AUTHPROXY_CONNECTOR_KEY_FILE`).

With Docker Compose, next to the app it serves (the key from a file, as a Compose secret):

```yaml
services:
  app:
    image: ghcr.io/example/my-app
    # no ports: — nothing is published
  authproxy-connector:
    image: ghcr.io/getauthproxy/connector:latest
    restart: unless-stopped
    environment:
      AUTHPROXY_CONNECTOR_TO: http://app:3000
      AUTHPROXY_CONNECTOR_KEY_FILE: /run/secrets/authproxy_tunnel_key
    secrets: [authproxy_tunnel_key]
    depends_on: [app]
secrets:
  authproxy_tunnel_key:
    file: ./authproxy-tunnel-key.txt   # chmod 600
```

Verify an image before you run it, either its cosign signature or its GitHub build-provenance
attestation (both made by this repository's `docker.yml`):

```bash
cosign verify ghcr.io/getauthproxy/connector:latest \
  --certificate-identity-regexp '^https://github.com/getauthproxy/connector/\.github/workflows/docker\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify oci://ghcr.io/getauthproxy/connector:latest --repo getauthproxy/connector \
  --signer-workflow getauthproxy/connector/.github/workflows/docker.yml
```

The image's SBOM and SLSA provenance (BuildKit) are in the registry too:
`docker buildx imagetools inspect ghcr.io/getauthproxy/connector:latest --format '{{json .SBOM}}'`
(or `.Provenance`).

### From source

```bash
cargo install --locked --git https://github.com/getauthproxy/connector
```

Rust 1.85 or newer. Not published on crates.io.

### Updating

```bash
authproxy-connector update      # asks first; --yes to skip the question, --check to only look
```

It updates the connector the way it was installed:

| Installed with | `authproxy-connector update` |
|---|---|
| Homebrew | runs `brew upgrade getauthproxy/tap/authproxy-connector` (prints it first) |
| `cargo install` | runs `cargo install --locked --force --git … --tag vX.Y.Z authproxy-connector` |
| The installer script, a release binary | downloads the new release binary from GitHub, checks it against the release's `SHA256SUMS`, checks that it runs, then replaces the old one in place |
| The container image | changes nothing: `docker pull ghcr.io/getauthproxy/connector:<version>` and recreate the container |
| A package manager, a directory you can't write | changes nothing and tells you what to run |

A running connector keeps the old version until you restart it. `authproxy update` (the CLI) updates the
connector on your `PATH` too, including connectors older than this command.

**Update notice.** When it connects, the relay tells the connector the latest and the oldest supported release.
At the first connect of a run, an older connector logs "A newer authproxy-connector is available" (at most once
a day, hidden by `--quiet`); one below the supported minimum logs a warning at every start. It logs this even
when the output isn't a terminal (Docker, systemd), since the log is where you'll see it.
`AUTHPROXY_NO_UPDATE_NOTICE=1` turns it off. The connector contacts GitHub only when you run `update`.

## Usage

```
authproxy-connector run [<org>/<site>] --to <url>   Connect a site's tunnel
authproxy-connector run [<org>/<site>] --mcp -- <program> [<args>…]
                                                    Serve an MCP server that speaks stdio
authproxy-connector run [<org>/<site>] --to <url> --mcp
                                                    The same for one that speaks HTTP
authproxy-connector <port>                          Tunnel http://localhost:<port> through your
                                                    site for this directory (created if needed;
                                                    the same site and URL as `authproxy share`)
authproxy-connector login                           Sign in with your browser (interactive use)
authproxy-connector logout                          Forget the saved login
authproxy-connector update [--check] [--yes]        Update to the latest release
authproxy-connector version | help
```

| Option | Environment | Meaning |
|---|---|---|
| `--to <url>` | `AUTHPROXY_CONNECTOR_TO` | The local app: `http(s)://host[:port]`, an origin with no path. The connector only ever connects there |
| `--host-header rewrite\|preserve` | `AUTHPROXY_CONNECTOR_HOST_HEADER` | `rewrite` (default): your app sees its own local address. `Host` is always the target's. On a form, a `fetch` or a WebSocket from the site's own pages, `Origin`, `X-Forwarded-Host` and `Referer` name the target too, so the checks of Next.js, n8n, Django, Express and others pass; page loads keep the public host in `X-Forwarded-Host`. `X-Forwarded-Proto` is always `https`, as for your visitors. A redirect to the target becomes one to the site. `preserve`: the public address everywhere, for an app configured with it, and for apps that also compare the scheme: Rails, SvelteKit, Sinatra, Open WebUI, and Django with `SECURE_PROXY_SSL_HEADER` |
| `--key-env <VAR>` | | Read the connector key from `VAR` instead of `AUTHPROXY_CONNECTOR_KEY` |
| `--key-file <path>` | `AUTHPROXY_CONNECTOR_KEY_FILE` | Read the connector key from a file |
| `--takeover` | | Replace a connector with another identity that holds the site (its admins get an email) |
| `--local-insecure-tls` | | Don't verify the local target's certificate (a self-signed dev certificate). The relay connection is always verified |
| `--system-ca` | `AUTHPROXY_CONNECTOR_SYSTEM_CA=1` | On a [network that re-signs TLS](#networks-that-re-sign-tls): also accept this system's CA roots for AuthProxy. Whoever runs that network's proxy can then read and change the tunnel's traffic |
| `--mcp -- <program> …` | | Instead of `--to`: [an MCP server that speaks stdio](#--mcp-an-mcp-server-that-speaks-stdio) |
| `--mcp-max <n>` | | With `--mcp`: how many programs may run at once (default 8, at most 64) |
| `--mcp-new` | `AUTHPROXY_CONNECTOR_MCP_NEW=1` | With `--mcp --`: also serve clients of MCP 2026-07-28 in that version. All conversations of one person in one app then share a program, instead of one each |
| `--quiet` | | No access log. With `--mcp`, nor what the program writes on stderr |
| `--org <org>`, `--name <name>` | | For `<port>`: the organization (if you belong to several) and the project name (default: the current directory's) |
| `--allow <list>` | | For `<port>`: emails and `@domain` entries to **add** to who may sign in. Comma-separated, repeatable. `*` and public mail domains (`@gmail.com`, …) are refused |
| `--reset-allow` | | For `<port>`: who may sign in becomes you plus this run's `--allow` (earlier entries are removed) |
| `--staging` | `AUTHPROXY_ENV=staging` | AuthProxy's staging environment |

Every request reaches your app with `X-Forwarded-Host` (the public host), `X-Forwarded-Proto:
https`, `X-Forwarded-For`, and AuthProxy's identity headers. The connector speaks HTTP/1.1 to the
app, one connection per request, and streams both ways: server-sent events, MCP Streamable HTTP and
NDJSON arrive as your app writes them.

**WebSockets** (from 0.2.0): a WebSocket to the site reaches your app as an ordinary RFC 6455 handshake to the `--to` target,
with the same `Host` / `Origin` rules and the client's `Sec-WebSocket-Protocol` list (no
compression is offered). A refusal (any status but 101) goes back to the browser as it is.
Messages stream both ways under the tunnel's flow control, up to 1 MiB each; text must be UTF-8
(else close 1007). Pings from your app are answered by the connector. The access log has one line
per socket, when it closes: path, close code, duration and message counts, never contents.

**Cookies:** AuthProxy drops `Set-Cookie` headers that have a `Domain` attribute or use a name
reserved for AuthProxy. The connector warns once when your app sends one.

**Quota notices:** when the site nears its monthly tunnel quotas, the connector prints a warning.

### `--apps`: several apps with one connector

One program and one key can serve several sites, and private MCP servers and APIs, of your organization. It needs
a connector from the dashboard's **Connectors** page (where your organization has that page) and its key, which
starts with `aptk2_`. The dashboard says **which** apps the connector serves; a file on this machine says
**where** each one runs:

```
# apps
grafana        = http://localhost:3000
n8n            = http://localhost:5678 --host-header preserve
server/observe = http://observe:8000
```

```sh
AUTHPROXY_CONNECTOR_KEY=aptk2_… authproxy-connector run --apps ./apps
```

- The name is the app's short name in AuthProxy, with `server/` in front of an MCP server or API. The dashboard shows
  each line to copy. `--host-header` and `--local-insecure-tls` go after the address.
- **No restart** for a new app: the connector reads the file and asks AuthProxy once a minute. A `#` starts a comment, to
  the end of its line. An app that is switched off ends alone, and comes back by itself.
- Without a file: `--app grafana=http://localhost:3000`, once per app, or `AUTHPROXY_CONNECTOR_APPS` with the lines separated
  by `;`. Then a new line needs a restart.
- Each app has its own connection; an error in one doesn't touch the others. They share this process, its memory and
  the machine's network.
- **The key opens all of this connector's apps.** Whoever has it can answer in their place and read the requests made to
  them. It gives nobody an address on your network: those are in your file only, and never sent to AuthProxy.
- Started twice with the same key, the newer program serves; the older one waits, says so, and takes over within about
  five minutes if the newer one is gone.
- **Only two things end the program:** a refused key (code 3) and a version that is too old. A disabled site or somebody
  else's connector ends nothing: that app waits. A list of apps that is suddenly empty
  ends nothing either: leave a comment line to say that there is none.

In a container, mount the **folder** of the file, not the file alone: `-v ./connector:/etc/connector:ro … run --apps
/etc/connector/apps`. Many editors save a file by replacing it, and a container that mounts one file keeps the old one.
Inside a container, `localhost` is the container itself.

### `<port>`: your site for this project

`authproxy-connector <port>` signs in (see [Credentials](#credentials)), picks the organization (your
only one, or `--org`), and asks AuthProxy for **your** tunnel site for this project with
`sites_share` (`POST /api/<org>/shares`), the operation [`authproxy share`](https://authproxy.app/docs/share)
calls. So both commands give a project the same site and the same URL. Then it runs the tunnel to
`http://localhost:<port>`.

- **Only your own site is reused:** a tunnel site you created, in that organization, for that
  project's slug (derived from the project name). If that slug isn't available for your share (a
  teammate's site or any other site has it, or it is reserved, like `app` or `api`), you get your
  own site with a short suffix fixed for your account (`my-app-k3x9`), and the connector says so.
  The other site is never touched. *Changed in 0.3.0:* 0.2.0 reused any site of the organization
  whose slug or name matched, a teammate's included.
- **Who may sign in:** by default only you (the email of your AuthProxy account). `--allow` adds
  people and domains; a later run never removes them. `--reset-allow` replaces the list with you
  plus that run's `--allow`. `*`, `@*` and public mail domains as domains (`@gmail.com`,
  `@outlook.com`, …) are refused before anything is sent; a named address there
  (`alice@gmail.com`) is fine. AuthProxy checks the same rules again and refuses a site whose access
  it can't edit this way (`policy_not_editable_here`: change it in the dashboard).
- **It writes to a site it reuses** (0.2.0 never did): a site that was turned off, by you or an
  admin, is turned back on, and you are put back on its allow list if you were removed from it.
- Your role needs `sites:create` in the organization (owner, admin or member), and your sign-in the
  `dashboard:write` scope; a refusal exits with code 3. A `--allow` refusal exits with code 1.
- `--name` (or the directory's name) is trimmed; an empty one becomes `local-app`.
- **Older AuthProxy:** against a dashboard without `sites_share` (an HTTP 404 with no error code;
  a coded 404 means the organization doesn't exist or you aren't a member), the connector uses the
  0.2.0 calls (`sites_list` + `sites_create`, with 0.2.0's reuse rule); `--allow` and
  `--reset-allow` are then refused rather than ignored. Both paths are kept until at least
  2027-06-30.
- With a connector key, `<port>` connects the key's site and creates nothing; `--allow` needs a
  sign-in.

### `--mcp`: an MCP server that speaks stdio

Most MCP servers are programs that a desktop client starts and talks to over stdin and stdout. Clients on the
web can only reach a server at an HTTPS address. This gives such a program one, for a site of type **MCP**:

```bash
authproxy-connector run acme/notes --mcp -- npx -y @modelcontextprotocol/server-filesystem ~/notes
```

```
12:04:29 Starting npx once, to check it (the first time, it may have to be downloaded)…
12:04:31 ✓ npx answers MCP as "secure-filesystem-server".
12:04:31 ✓ https://notes-x7k.on.authproxy.app/mcp → npx (MCP over stdio)
```

> **Whoever may sign in to the site can use everything the program can do.** It runs as you, on your
> computer, with your files, your network and your environment variables. Limit it with its own options, and
> limit who gets in with the site's access rules. Give a file server one folder, never your home directory: that
> one also holds saved sign-ins, the connector's and other tools'.

- **One program per MCP session.** Two people, or two conversations, never share one. A session belongs to
  the person who opened it.
- **Signed-in callers only.** A request in which AuthProxy names no one gets a 401 and starts nothing: a public
  path, if the site is changed to another type, or an MCP server whose identity headers are turned off.
- **A caller can't choose your folders.** MCP clients can announce folders of their own computer (roots), and some
  programs, the reference file server among them, then open those instead of the ones on their command line. Here the
  client is on another computer, so roots never reach the program. For a server that speaks HTTP, `--to <url> --mcp` does
  the same; without `--mcp`, it gets what the client sends.
- **Clients can do a little less.** Of a client's abilities, only sampling and elicitation are announced, so a server may leave
  out what needs others, such as MCP Apps. With `--to <url> --mcp`, a POST to any path must be an MCP message: a form gets a 400.
- **The program can't see who is calling:** stdio has no place for it. AuthProxy's access log shows it.
- **At most 8 programs at once** (`--mcp-max`), and from 4 on, one place is always left for somebody else. When no place
  is left, a new session stops an idle program: the caller's own, one of somebody who has several, or one idle for 5 minutes.
  A program that somebody waits for is never stopped; the new session is refused instead (503).
- **A program stops** after an hour without a request, with its session, and with the connector. After an idle
  stop or a crash, the next request starts it again under the same session, **without what it had in memory**. If it
  then describes itself differently, or crashes 3 times in a minute, the session ends.
- **You see it when it stops working.** The program must answer before the tunnel opens. If it can't start 3
  times in a row later on, the connector closes the tunnel and exits with code 1.
- **No shell:** the program and its arguments come from your command line only, as a list. It gets your
  environment without the `AUTHPROXY_*` variables. Its stderr goes to your terminal, never to a caller.
- **No orphans:** the connector stops the program and everything it started. If the connector itself is
  killed, the program's stdin closes, which ends any MCP server that follows the specification. On Windows, the same goes
  for what `npx` started, if `npx` itself crashes.
- **Protocol:** MCP Streamable HTTP with sessions (2025-03-26 to 2025-11-25). A client that also speaks 2026-07-28 falls back to them.
  Messages up to 10 MiB. No batches, no protocol extensions such as tasks, and no resumption of a broken stream.
- **Clients that speak only 2026-07-28** need `--mcp-new`; the connector tells you when one was refused. Your program doesn't have to know that
  version: the connector keeps a session with it and translates, its questions to the person included (they have 10 minutes to answer). It is
  off by default because that version doesn't say which conversation a request belongs to: all conversations of one person in one app then
  share a program, and what it remembers, such as an open browser page. Two people still never share one. Clients that speak both use it too.
- **A program that speaks only 2026-07-28** is served in that version without the option. Clients of older versions can't use it.
- The container image holds no other program, so `--mcp` needs an image of your own with the connector in it.

### Credentials

- **Connector key** (`aptk1_…` for one site, `aptk2_…` for a connector with [several apps](#--apps-several-apps-with-one-connector)): for servers and containers. Created in the dashboard, shown once,
  revocable in one click. Read from `AUTHPROXY_CONNECTOR_KEY`, `--key-env`, or a file. **Never accepted
  as an argument**: command lines are visible to every user of the machine.
- **Sign-in**, for laptops. Each connection uses a fresh 60-second, single-use ticket minted with
  your session; your role needs `sites:edit` on the site. The connector uses, in order:
  1. its own login (`authproxy-connector login`, a device-grant sign-in), stored in
     `~/.config/authproxy-connector/credentials.json` (`0600`; `%APPDATA%\authproxy-connector` on
     Windows; `AUTHPROXY_CONNECTOR_CONFIG_DIR` overrides);
  2. **the `authproxy` CLI's session**, if you signed in with the CLI
     (`~/.config/authproxy/credentials.json`, or `AUTHPROXY_CONFIG_DIR`). The connector only *reads*
     it, and only the access token: it never writes the CLI's file and never uses its refresh token
     (refresh tokens rotate, so that would sign the CLI out). It uses the session only when the file
     is `0600` and yours, the session has `dashboard:write`, and it is for the same AuthProxy
     environment. When that token expires, any `authproxy` command refreshes it; a running tunnel
     whose next reconnect finds it expired says so and retries every minute.

One connector serves a site at a time. A restart of the same connector (same key or same login)
takes over at once; a different one is refused unless you pass `--takeover`.

### Networks that re-sign TLS

Many company networks, and some antivirus programs, decrypt TLS and sign it again with a CA of their
own. The connector refuses that by default, says so, and keeps retrying. TLS is what proves that the
connector talks to AuthProxy, so whoever holds that CA could read and change your app's traffic, the
identity headers included, and use the connector's credentials (details in
[SECURITY.md](SECURITY.md#networks-that-re-sign-tls)). In order of preference:

1. **Ask for an exemption** from TLS inspection for `tunnel.authproxy.app`, and, unless you use a
   connector key, for `dash.authproxy.app` and `authproxy.app` (sign-in and tickets).
2. **Accept it knowingly** with `--system-ca` (or `AUTHPROXY_CONNECTOR_SYSTEM_CA=1`). The built-in
   roots are still tried first. Only when they don't know the issuer does the connector connect again
   and accept the system's roots too, and it logs a warning when it does. `SSL_CERT_FILE` and
   `SSL_CERT_DIR` (PEM) replace the system's store; without `--system-ca` they are ignored. If the
   roots can't be read at start, it exits with code 2 and names the file.

The container image has no trust store, so mount your network's CA (readable by user 65532):

```bash
docker run -d --restart unless-stopped -e AUTHPROXY_CONNECTOR_KEY \
  -e AUTHPROXY_CONNECTOR_SYSTEM_CA=1 -e SSL_CERT_FILE=/ca.pem -v "$PWD/company-ca.pem:/ca.pem:ro" \
  ghcr.io/getauthproxy/connector run --to http://my-app:3000
```

- An expired certificate, or one for another host, is always refused. Nothing turns verification off
  for AuthProxy.
- Every reconnect applies the same rule and reads the CA files again, so a renewed CA needs no restart.
- `AUTHPROXY_BUILTIN_CA_ONLY=1` wins over the opt-in, for machines where it must never apply.
- `authproxy-connector update` never uses the opt-in: it doesn't replace itself over a connection that
  someone else could rewrite.
- **Such a proxy must also let WebSockets through.** Some don't until they are configured to (Squid,
  for example, answers HTTP 426), and only the network's administrator can fix that. The connector
  says so when it gets that answer.

### Outbound proxies

On a network that only lets traffic out through an HTTP proxy, set the usual variables:

```bash
export HTTPS_PROXY=http://proxy.example.com:3128      # or http://user:password@…
export NO_PROXY=internal.example.com
```

- They apply to the connections to AuthProxy (the relay, sign-in, tickets) and to
  `authproxy-connector update`. **Your app is never reached through the proxy**, whatever they say.
  *Changed after 0.4.0*, which ignored them: if `HTTPS_PROXY` is already set where the connector runs,
  it now goes through that proxy, and says so when it starts.
- The first one set wins: `https_proxy`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY`. `NO_PROXY` (or
  `no_proxy`) lists, separated by commas, hosts to reach directly: `example.com` covers its subdomains
  too, as do `.example.com` and `*.example.com`; `example.com:443` covers one port; `*` is everything.
- TLS goes through the proxy unopened (HTTP `CONNECT`), verified as without one. If the proxy re-signs
  TLS, see [above](#networks-that-re-sign-tls).
- A user name and password in the URL (percent-encoded where needed) go to that proxy only, with Basic
  authentication over an unencrypted connection, and are never printed.
- Not supported: SOCKS, proxies reached over TLS (`https://`), PAC files, and NTLM or Kerberos
  authentication. A value that can't be used is ignored with a warning, and the connector connects
  directly.
- A proxy that refuses (HTTP 403 or 407, for example) is named in the log, and the connector retries.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Stopped (Ctrl-C, SIGTERM, or the relay ended the tunnel normally) |
| 1 | Error. With `--mcp`: the program doesn't work, or can't start any more |
| 2 | Usage error |
| 3 | Credential refused, or AuthProxy disconnected the connector (a key revoked, the site disabled, deleted or switched to a public URL), or the site can't take a tunnel (plan limit). With a login, also: no such site, or your role can't edit it |
| 4 | Log in again (`authproxy-connector login`) |
| 5 | Another connector holds the site (`--takeover`), or a newer one replaced this one |
| 6 | This version is no longer supported (the relay says so): upgrade |
| 10 | `authproxy-connector update --check` found an update |

Everything else is retried: network loss, relay restarts (reconnect at once), rate limits, and a
refusal that doesn't come from the relay, such as a company proxy's block page (back-off from 0.5 s
to 30 s, with jitter).

## How it works

The wire protocol is `authproxy-tunnel.v1`: binary frames over one WebSocket, with HTTP/2-style
streams, credit-based flow control in both directions, and resets. `vectors/` is its executable
specification, shared with the relay; `cargo test` runs all of it. In this repository:

| Module | Role |
|---|---|
| `src/protocol/` | Frames, heads, NOTICE, the terminal sanitizer, and the sans-IO connector engine |
| `src/ws.rs` | RFC 6455 client |
| `src/net.rs` | TCP/TLS streams shared by a reader and a writer thread |
| `src/proxy.rs` | Outbound HTTP proxies (`HTTPS_PROXY`), never for your app |
| `src/trust.rs` | Which CAs may vouch for AuthProxy: the built-in roots, `--system-ca` |
| `src/tunnel.rs` | One relay connection: the session thread and one worker per request |
| `src/http1.rs` | The local leg: HTTP/1.1 to your app |
| `src/mcp/` | `--mcp`: sessions, one program each, and its start, messages and end |
| `src/wsleg.rs` | The local leg of a WebSocket: its handshake, and the pumps both ways |
| `src/supervisor.rs` | Reconnects, back-off, close codes |
| `src/api.rs`, `src/oauth.rs` | Credentials, connect tickets, device-grant login |
| `src/share.rs` | `<port>`: your site through `sites_share` |
| `src/tls.rs` | HTTPS client for the AuthProxy API and `update` |
| `src/update.rs`, `src/notice.rs` | `update`, and the update notice |

It is hand-written on the Rust standard library. The only dependencies are the TLS stack (`rustls`
with `ring`, `webpki-roots`, and `rustls-native-certs` for `--system-ca`), `ctrlc`, and `nix` (which `ctrlc`
uses too) to signal the program of `--mcp`. See [SECURITY.md](SECURITY.md) for what it guarantees.

`AUTHPROXY_CONNECTOR_DEBUG=1` prints a trace of stream events (ids, codes and sizes, never
contents).

## Releases

Releases are automatic, with [release-plz](https://release-plz.dev): pull request titles are
Conventional Commits, and merging the release pull request it opens tags `vX.Y.Z`, publishes the
binaries with `SHA256SUMS` and attestations, and then the container image with the same version.

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). "AuthProxy" is a trademark: see
[TRADEMARKS.md](TRADEMARKS.md).
