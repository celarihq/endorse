# Contributing

Bug reports and questions are welcome as issues. For a security problem, see [SECURITY.md](SECURITY.md) instead.

## Patches

Pull requests can't be merged yet. endorse is under the AGPL, and a patch is only taken with a signed contributor agreement, which gives the project the right to license that patch on other terms as well. The agreement isn't set up yet. Until it is, please open an issue that describes the change.

## Checks

```sh
mise run check
```

This runs `cargo fmt --check`, clippy with `-D warnings` and the tests, with the tools pinned in `mise.toml`. [Development](docs/development.md) has the layout and what the tests cover.
