# Contributing to DriveBy

Thanks for your interest! DriveBy faces hostile traffic by design, so the bar for a change is: does it
make DriveBy more useful **without** making it easier to attack, and can it be rebuilt from the spec?

## Before you start

- **The [`spec/`](spec/README.md) folder is the source of truth.** Every decision about behavior,
  data, reports, build, or process is recorded there, in the same commit that makes it. Read
  [`spec/README.md`](spec/README.md), [`spec/04-process.md`](spec/04-process.md), and
  [`spec/17-security.md`](spec/17-security.md) first.
- For anything bigger than a fix, open an issue first so we can agree on the design.
- **Security problems:** please report them privately, as described in [SECURITY.md](SECURITY.md).
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Building

You need [Rust](https://rustup.rs/). The exact toolchain is pinned in `rust-toolchain.toml`, and
`rustup` installs it automatically the first time you build. Changing the report UI (`ui/`) also
needs Node.js 24 LTS; building DriveBy without changing the UI doesn't, because the built UI is
committed.

```sh
cargo build                # every program
cargo test                 # the test suite
cargo xtask ui             # check the report UI and rebuild ui/dist/ after changing ui/
cd ui && npm run dev       # the report UI's development page, with live reload
```

A sample report from synthetic traffic (`cargo xtask demo`) arrives with the reporter.

## Before every commit

Run the same checks CI runs, and commit only if all of them pass:

```sh
cargo xtask gate
```

which runs `cargo fmt --check`, `cargo clippy` (warnings are errors), `cargo test`, `cargo deny
check`, a release build, and, when `ui/` changed, the UI's lint, type check, tests, license check, and
bundle comparison. Install `cargo-deny` once with `cargo install --locked cargo-deny`.

## Rules worth knowing

- **The sensors only record** (`driveby-listen`, `driveby-capture`): no parsing, no outbound
  connections, no serving, a limit on everything. Changes there say in the pull request how they keep
  to [spec 17](spec/17-security.md), and come with hostile-input tests.
- **Traffic data is never interpreted:** never in a shell command, file path, regex, format string,
  or HTML, and never used as a network destination.
- **Never point a sensor at the open internet while developing**; tests use local ports and synthetic
  traffic. Don't commit real captured traffic.
- **Dependencies:** few, and permissively licensed ([spec 15](spec/15-licensing-and-sbom.md)). A new
  dependency, dataset, or rule source is a decision in the spec.
- **Rules** for the classification rule pack (`rules/`) are very welcome: each needs a test fixture
  and a reference (a CVE, an advisory, or published research).
- **Tests:** new behavior and every bug fix come with tests ([spec 18](spec/18-testing.md)); a new
  parser of outside data also gets a fuzz target in `fuzz/`.
- **Pull requests:** one per piece of work, merged with a merge commit after every CI check passes.
  Say what changed, which decisions (D-numbers) it records, and how you tested it.

## License

By contributing, you agree that your contribution is released under the project's
[MIT license](LICENSE).
