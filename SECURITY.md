# Security policy

Please report vulnerabilities privately, through GitHub's
[private vulnerability reporting](https://github.com/getauthproxy/connector/security/advisories/new)
or by email to hello@authproxy.app with "Security" in the subject. Don't open a public issue. The
organization-wide policy (what it covers, what to include in a report, how we handle it) is in
[getauthproxy/.github](https://github.com/getauthproxy/.github/blob/main/SECURITY.md).

## What the connector guarantees

These are bugs if they don't hold; reports are welcome.

- **It only connects out.** One WebSocket to the AuthProxy relay (with `--apps`, one per app, and one HTTPS question about once a minute), over TLS that is always
  verified, plus HTTPS calls to the AuthProxy API when you sign in, and to GitHub when you run
  `update`. With `HTTPS_PROXY` set, these go through that proxy, which carries the TLS without
  opening it; its user name and password are sent to it alone. It listens on no port.
- **Only the CAs you accept.** The Mozilla roots compiled in, and nothing else unless you pass
  `--system-ca` ([below](#networks-that-re-sign-tls)). `update` never accepts another CA. Expired
  certificates and certificates for another host are always refused, and no credential is sent
  before the certificate is verified.
- **It only reaches its target.** Each request, and each WebSocket, goes to the `--to` origin,
  whatever the request says. The relay can't use it to reach other hosts on your network.
  With `--apps`, each app's requests go to the address on that app's line, and only there. AuthProxy can say which
  of your lines to use, by name; it never sends an address, and none of yours is sent to it.
- **With `--mcp`, it only runs your program.** The program and its arguments come from the command line alone:
  nothing a caller sends chooses them, adds to them or reaches a shell (on Windows, a `.cmd` file such as `npx`
  runs through `cmd.exe`, as Windows requires, with escaped arguments). No port is opened: only requests from the relay
  reach the program, so web pages and other programs on your computer can't. A caller can't use another caller's
  session, nor tell the program which folders to open (MCP roots). The program doesn't get the connector's credentials or `AUTHPROXY_*` variables. What the program itself lets
  a caller do is up to you: it runs with your rights.
- **No request smuggling.** Request heads are validated (methods, targets, header names and values:
  no CR, LF or NUL) before anything is written to the local socket, and the body length is
  enforced against `content-length`.
- **Credentials stay put.** A connector key comes from the environment or a file, never argv. The
  interactive login lives in a `0600` file. The `authproxy` CLI's session is only read (its access
  token, never its refresh token, never written), and only from a `0600` file owned by you. Neither is printed, logged or sent anywhere but the
  relay (in the `Authorization` header) and the AuthProxy API.
- **Your terminal is safe.** Strings from the network pass a sanitizer that removes control
  characters, escape sequences and bidi controls before they are printed.
- **No telemetry.** The access log is printed in your own terminal only.

The wire protocol is `authproxy-tunnel.v1`; `vectors/` is its executable specification.

## Networks that re-sign TLS

TLS is the only thing that authenticates AuthProxy to the connector: there is no second signature
inside the tunnel, and the connector's credential is a bearer token. By default, a proxy that
re-signs TLS is therefore refused. With `--system-ca`, you accept the CAs your system trusts, and
anyone who can use one of them on the connector's network path can:

- **read** every request and response in the tunnel: bodies, your app's cookies, and AuthProxy's
  identity headers (who your visitors are);
- **change** them, and **send your app requests of their own**, with any identity headers. They reach
  only the `--to` origin. An app that verifies the
  [signed identity JWT](https://authproxy.app/docs/signed-identity) refuses a made-up identity, but
  the JWT doesn't cover the rest of the request, and a captured one works until it expires;
- **use the connector's credentials**: a connector key is long-lived and lets its holder serve your
  site from elsewhere until you revoke it; a connect ticket works once, within 60 seconds; a sign-in
  exposes its access and refresh tokens, which act on your AuthProxy account within their scopes.

They don't see your visitors' sign-in, which happens between the browser and AuthProxy. If you stop
trusting that network, revoke the connector key, or run `authproxy-connector logout` from another
network.

## Supported versions

The latest release. A version the relay no longer supports is told so when it connects (close code
4010, or HTTP 426) and exits with code 6.
