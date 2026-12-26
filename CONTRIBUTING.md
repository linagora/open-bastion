# Contributing to Open Bastion

These rules apply to every contribution, human or agent. Security issues are
reported privately, see [SECURITY.md](SECURITY.md).

## Building and testing

```sh
cmake -S . -B build && cmake --build build && ctest --test-dir build
for t in tests/test_ob_*.sh; do bash "$t"; done
```

`tests/run-tests-junit.sh` runs both halves and writes JUnit reports,
`build/test-results/ctest.xml` and `build/test-results/shell-tests.xml`,
each naming the commit under test and the time of the run. CI uploads
them on every run, and a release attaches them to the GitHub release as
certification evidence; the release reports come from the ubuntu-24.04
job, not from one run per package distribution. Pass ctest arguments
after `--`, for a local subset:
`tests/run-tests-junit.sh -- -R test_config`.

The man pages build by default, with the `man` target when `sphinx-build`
(`python3-sphinx`) is installed; without Sphinx they are skipped, and
asking for them explicitly with `-DBUILD_MAN=ON` makes their absence
fatal. The HTML documentation is off by default: use `-DBUILD_DOC=ON`
and the `doc` target. [.github/workflows/ci.yml](.github/workflows/ci.yml) is the reference for
what CI runs.

To build Debian packages from the working tree, use `scripts/build-dev-deb`
(it passes its arguments to `dpkg-buildpackage`, default `-us -uc -b`). The
packages get the version `0.<build time>~<git describe>`, for example
`0.1790323200~0.6.3.200.ge546ab3`, with a `.dirty` suffix when the tree has
uncommitted changes. Two dev builds, or a dev build and a release, can then be
told apart in `dpkg -l`, and a newer build installs as an upgrade.
`debian/changelog` is modified only during the build and restored afterwards,
including on failure. Release packages are still built with a plain
`dpkg-buildpackage` and keep the `debian/changelog` version.

Until 1.0, a dev build sorts above every release: `apt upgrade` does not bring
a host back from a dev build to a release. Force it with
`apt install open-bastion=<version> --allow-downgrades`.

## Desktop SSO code

`-DINSTALL_DESKTOP=ON` defines `ENABLE_DESKTOP_SSO`. The `.deb` and `.rpm`
packages build with it, so the PAM module of the `open-bastion` package
carries the Desktop SSO code. The module must therefore behave the same with
or without it, Desktop SSO features aside:

- an `#ifdef ENABLE_DESKTOP_SSO` block holds a Desktop SSO feature and
  nothing else; anything a server uses stays outside, even when a Desktop
  SSO feature uses it too;
- a Desktop SSO setting is added to the parser and to `desktop_sso_keys[]`
  (or `desktop_sso_flags[]` for a PAM flag) in `src/config.c`, so a build
  without Desktop SSO ignores it with its own message instead of reporting
  a typo;
- CI runs `ctest` on both builds; run both locally when touching such a
  block:

```sh
cmake -S . -B build-core -DINSTALL_DESKTOP=OFF && cmake --build build-core && ctest --test-dir build-core
cmake -S . -B build-desktop -DINSTALL_DESKTOP=ON && cmake --build build-desktop && ctest --test-dir build-desktop
```

## Code comments

- Comment only unconventional or tricky code: a non-obvious
  constraint, a workaround, a subtle ordering, a security-relevant
  detail.
- Never paraphrase the code. If the comment restates what the next
  lines do, delete it.
- No project history in comments: no "used to", "since 0.6", "replaced
  the cron jobs". Exception: rare cases where the history is required
  to understand why the implementation looks the way it does.
- No design rationale in build files, packaging scripts or config
  files. Link to the relevant documentation instead, if anything.
- When you change code, update or remove the comments around it. An
  obsolete comment is worse than no comment: it misleads reviewers,
  auditors and agents.

## Documentation

- Document architecture choices and feature implementation once, in
  reStructuredText, in the project documentation within the `doc`
  folder.
- Record significant decisions as a short architecture decision record
  in a single place; do not duplicate them in comments, changelog or
  commits.
- Elsewhere, reference that document rather than repeating its content.
- Executables exposed to end-users and administrators are documented in
  reStructuredText under `doc/references/man/`. It's the right place to
  document command line options. The troff man pages the packages install
  are generated from those documents by the build (`-DBUILD_MAN=ON`), never
  edited directly.
- Figures are stored SVG files under `doc/diagrams/`, named after the
  SHA-1 of the `.. mermaid::` block they render, so neither the site nor
  the `open-bastion-doc` package needs a browser. The build stops and
  names the command when a block has no such file.
- After editing a diagram, run `scripts/render-mermaid-diagrams`, commit
  the new SVG and `git rm` the old one: the script reports it as an
  orphan and never deletes it.
- Every block carries an `:alt:` line saying what the figure shows: the
  build stops without one, because a reader who cannot see the image has
  nothing else to go on. The options are not part of the hash, so adding
  or rewording one does not renumber the figure.

## Specific files

### CHANGELOG.md

- Audience: administrators operating Open Bastion.
- List user-visible changes only: new features, behaviour changes,
  removals, fixes, security notes.
- The `Unreleased` section describes the difference with the last
  release, not the intermediate steps taken during
  development. Rewrite entries rather than appending corrections.
- Keep entries short; link to the documentation for details.

### UPGRADE-NOTES.md

- Audience: administrators upgrading between released versions.
- State only the actions required and their observable effects.

## Git commit messages

- Audience: developers.
- A concise subject line, then a short body explaining why when it is
  not obvious. Not a diary, not a copy of the documentation.
- Reference issues/PRs here — this is where history belongs.

## Before submitting

- [ ] Every comment explains something non-obvious and still true.
- [ ] No history, issue numbers or rationale in comments or build
      files.
- [ ] Design changes are documented once, in ReST.
- [ ] CHANGELOG entries are written for administrators and reflect the
      current state.
- [ ] Commit messages are concise and explain why.
- [ ] The build and the tests pass.
