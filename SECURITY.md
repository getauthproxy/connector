# Security policy

Please report vulnerabilities privately, through GitHub's
[private vulnerability reporting](https://github.com/getauthproxy/connector/security/advisories/new)
or by email to hello@authproxy.app with "Security" in the subject. Don't open a public issue. The organization-wide policy
(scope, response times, safe harbour) is in
[getauthproxy/.github](https://github.com/getauthproxy/.github/blob/main/SECURITY.md).

## What the connector guarantees

These are bugs if they don't hold; reports are welcome.

- **It only connects out.** One WebSocket to the AuthProxy relay, verified TLS (Mozilla roots
  compiled in, no opt-out). It listens on no port.
- **It only reaches its target.** Each request, and each WebSocket, goes to the `--to` origin,
  whatever the request says. The relay can't use it to reach other hosts on your network.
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

## Supported versions

The latest release. A version the relay no longer supports is told so when it connects (close code
4010, or HTTP 426) and exits with code 6.
