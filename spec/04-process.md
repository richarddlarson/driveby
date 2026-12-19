# 04 — Development Process

These rules apply to everyone working on DriveBy, including the AI coding assistant (Claude Code).
They follow the owner's tmdu project (D-002, D-034).

## Spec discipline
1. **Every decision goes into `/spec`.** That includes behavior, data formats, reports, build,
   packaging, deployment, security, performance, and process. Record it in `02-decisions.md`, and
   also update whichever document it affects.
2. **Record decisions in the same commit that makes them.** Code and spec must never drift apart.
   A change to behavior with no matching spec update is incomplete.
3. **Rebuildability test.** Before finishing a piece of work, ask: "If the code were lost, could it be
   rebuilt from `/spec`?" If not, add what is missing.
4. **Open questions** go in `03-open-questions.md` until answered, then move to the decision log.
   **Feature requests and to-dos** go in `14-roadmap.md` as R-NNN items, keeping the owner's wording.
5. **`00-provenance.md` is never edited.** Neither are past entries in `session-log.md`.
6. **Program-specific behavior** goes in that program's document (06 listener, 07 capture, 08
   emulation); the data path of the reporter in 09 to 12; options and configuration in 13.
7. **License check.** Every new dependency, build tool, dataset, or rule source is checked against
   spec 15 and recorded as a decision in the same commit; `cargo deny check` and the UI's license
   check enforce it for code.
8. **Security review of exposed code.** Any change to a sensor (`crates/listen`, `crates/capture`,
   `crates/emulate`, `crates/harden`, `crates/record`'s writer) says in its pull request how it keeps
   to spec 17 (limits, privileges, sandbox), and comes with tests that feed it hostile input.
9. **Resource claims are measured.** A change that affects the sensors' memory, descriptors, or
   throughput, or the reporter's speed, comes with its measurement in the commit message and in
   spec 19 §4.

## AI assistant working rules
- At the start of every session, read `spec/README.md`, this document, and "Where we left off" at the
  top of `spec/14-roadmap.md`, then the documents the task touches.
- Ask the owner when a choice really belongs to them: anything users see in the reports or the
  command line, what DriveBy sends to the network or to other services, how it is distributed or
  deployed, and anything about the GitHub repository. Choose sensible defaults for purely technical
  details, record them as **Proposed** decisions, and say so.
- The repository root `CLAUDE.md` only points to this folder. The rules themselves live here.
- Keep it lean: prefer the standard library and the dependencies in spec 05 §6; prefer deleting code
  to adding it. In the sensors, every dependency is a liability; add one only with a decision.
- Never run a sensor against the open internet from the development machine; tests use local ports
  (spec 18). Captured real traffic is never committed: test corpora are synthetic (spec 18 §5).
- At the end of a session, update "Where we left off" in `14-roadmap.md`, moving the previous entry
  to `session-log.md`.

## Git
- Default branch is `main`. Make small commits with descriptive messages in the imperative ("Add the
  listener's per-source limits (D-0NN)"), naming the decisions they record. Each commit pairs a code
  change with its spec update.
- Commits made by the AI assistant end with its `Co-Authored-By` attribution line.
- Commit identity is set in the repository's git config (D-005).
- The bootstrap exception: the very first commit went directly to `main` (D-038).

### Repository files
The root has the usual files of an open-source project: `README.md` (what DriveBy is, install,
usage), `CHANGELOG.md` (each release, newest first, following "Keep a Changelog"; updated when a
release is cut), `CONTRIBUTING.md` (how to build, the commit gate, and the rules that matter,
pointing here), `SECURITY.md` (private reporting, checking a download, and safe operation),
`CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), and `LICENSE`. `.github/` holds issue forms (bug
report, idea; blank issues off, with a link to private security reporting), a pull request template
with the sections of §Git step 3, `dependabot.yml`, and the workflows (spec 16 §5).

### Repository protection
Set on GitHub (Settings → Rules, Code security, Actions), not in files, once CI exists (R-003):
- **`main`** (ruleset "Protect main"): changes only through pull requests, merged with a **merge
  commit** (squash and rebase are turned off for the repository); every CI check must pass first; no
  force-pushes and no deletion. The owner's admin role may bypass **only through a pull request**,
  never by pushing. Merged branches are deleted automatically. The required checks are the jobs of
  `ci.yml` (D-052): `Check (format, policy, UI)`, `Test (Linux x86_64)`, and `Test (Linux ARM64)`.
  A pull request needs no approving review (the owner works alone). Renaming a CI job means updating this list and the ruleset in the same pull
  request.
- **Release tags `v*`:** only the owner can create them, and nobody can move or delete one (two
  rulesets, as in tmdu).
- **Dependabot** alerts and security updates are on, with weekly grouped version updates for Cargo,
  npm, Docker, and the pinned Actions.
- **Code scanning:** CodeQL advanced setup (`.github/workflows/codeql.yml`) for Rust,
  JavaScript/TypeScript, the Actions workflows, and Python (the assistant's hook script). OpenSSF
  Scorecard's results go to code scanning too.
- **Secret scanning** with push protection is on. **Private vulnerability reporting** is on.
- **Actions:** every action pinned to a full commit SHA (required by the repository's Actions
  settings), read-only token by default, and pull
  requests from outside contributors need approval before their workflows run.
- **Repository details:** description "DriveBy: a hardened, low-interaction honeypot sensor for
  Linux that records drive-by traffic and turns it into interactive HTML reports"; topics `honeypot`,
  `security`, `threat-intelligence`, `network-monitoring`, `rust`, `linux`, `raspberry-pi`,
  `internet-scanning`, `ja4`, `reports`; wiki and projects off; issues and discussions on.

### One pull request per working session
1. **Start of a session:** update `main` from GitHub, then create a branch named
   `session/YYYY-MM-DD-<short-topic>` from it. All of the session's commits go on that branch.
   Nobody commits directly to `main`.
2. **Push only when the owner asks.** The owner may still be testing or adding changes. Committing
   locally is fine at any time.
3. **When the owner asks to push,** push the branch and open one pull request for the session (as a
   draft if more changes are expected). Its title names the session's main change. Its body lists
   what changed, the decisions recorded (D-numbers), roadmap items touched, how it was tested, and,
   for sensor changes, the security notes of §Spec discipline step 8. Later pushes update the same
   PR. The push, the PR, and the CI wait are handed to the background `ci-shipper` agent
   (§CI hand-off).
4. **The owner merges** when ready, or asks the assistant to, with a **merge commit**, not squash or
   rebase. The assistant never merges a PR unless the owner asks, and never pushes to `main`.
5. **After the merge:** delete the branch (on GitHub and locally) and fast-forward local `main`.

## Parallel work (background agents)
- When a background agent is editing files, the main session holds its own edits to the same files
  and applies them after the agent finishes, so neither overwrites the other.
- When background work finishes, the main session re-runs the commit gate itself before building on
  it.

## CI hand-off
Pushes and merges start GitHub Actions runs that take several minutes, so the main session never
waits on them.
1. **What is handed off:** every push the owner asks for (branch or tag), opening or updating the PR,
   waiting for CI, and a merge the owner asked for, with the branch cleanup after it.
2. **Who does it:** the background agent `ci-shipper`, defined in `.claude/agents/ci-shipper.md`
   (Haiku model, Bash tool only). The main session starts it in the background with the branch, the
   action (`push`, `push and merge`, or `push tag vX.Y.Z`), and, for a new PR, the title and body,
   written in full by the main session to the rules in §Git step 3. If that agent type is not loaded,
   use a general-purpose agent on the Haiku model and give it the file's instructions.
3. **What stays in the main session:** local commits and the commit gate, since a commit must not
   happen until the gate passes.
4. **The agent's limits:** it never edits files, commits, switches branches, force-pushes, pushes to
   `main`, deletes tags, or publishes a release. It merges only on the owner's request, with
   `--merge`, after every check has passed. If a check fails, it stops and reports the failing job's
   log; the main session fixes the problem and hands off again.
5. **Shared working folder:** the agent and the main session share one checkout, so the agent
   updates local `main` with `git fetch origin main:main` and deletes the old local branch only if it
   is not checked out.
6. **The guard:** a `PreToolUse` hook (`.claude/settings.json` running `.claude/hooks/ci-guard.py`)
   blocks `git push`, `gh pr merge`, `gh pr checks --watch`, and `gh run watch` in the main session.
   The agent starts those commands with `DRIVEBY_CI_AGENT=1`, which the hook allows. The hook matches
   the command text, so a command that merely mentions those words (for example in a commit message)
   is blocked too; reword it.
   - **Exception:** the bootstrap push of the first commit (R-001) is done by the main session with
     `DRIVEBY_CI_AGENT=1`, at the owner's request, because no CI exists yet to wait on.
7. **Reporting:** the agent's report is not shown to the owner. The main session relays it: PR link,
   each CI job's result, whether it merged, and the cleanup done.

## Commit gate
Before every commit, run these checks in this order (as CI does), and commit **only if all of them
pass**. Chain them with `&&` (never `;`), so a failure stops the commit:

```sh
cargo fmt --all --check \
  && cargo clippy --workspace --all-targets --locked -- -D warnings \
  && cargo test --workspace --locked \
  && cargo deny check \
  && cargo build --release --locked
```

`cargo xtask gate` runs exactly this chain (D-035, D-050), then the systemd unit check (`cargo xtask
units`, D-058; skipped where `systemd-analyze` is missing), then, when `ui/` differs from
`origin/main` (or with `--ui`), the UI's checks: the Node.js version, `npm ci --ignore-scripts`, type
checking, linting (including the HTML ban of D-049), its unit tests, the license check, and a
rebuild that must match the committed `ui/dist/` (D-022). `cargo fmt --all` fixes formatting;
`cargo xtask ui` rebuilds `ui/dist/` after a UI change.

- After pushing, confirm the CI run on GitHub is green. A local pass is not proof. The `ci-shipper`
  agent waits for the run and reports the result.
- Stage files deliberately and check `git status` before committing. Never commit `target/`,
  `node_modules/`, captured traffic, data folders, generated reports outside test fixtures, API keys,
  `.claude/` worktrees, or local settings (they are in `.gitignore`).
