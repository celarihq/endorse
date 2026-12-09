# Security

endorse is pre-release and hasn't had an independent security audit. It signs with real keys, so weigh that before you rely on it.

## Reporting a problem

Please don't open a public issue for a security problem. Report it privately through GitHub: on the repository's Security tab, choose "Report a vulnerability". Only the maintainers can read the report.

It helps to include:

- the version or commit
- what you did and what happened, with the smallest example that shows it
- what an attacker could gain

## What counts

- a signature made over something other than what was asked for
- a key, password, PIN, one-time code or token that is logged, written to disk or sent somewhere it shouldn't be
- a way past the server's token check, grants or policies
- a change to the server's audit log that its checks don't catch
- a signed file, timestamp or log proof that endorse accepts and shouldn't

The keys and certificates in the tests, most of them under `crates/endorse-core/tests/fixtures`, are for tests only and are public on purpose.
