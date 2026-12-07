# Contributing to Risu

Risu uses **trunk-based development**: `master` is always releasable, and all work happens on short-lived branches that are merged back into `master` through a pull request.

## Branches

| Branch | Purpose |
|---|---|
| `master` | The trunk. Protected. Always passes CI and could be released. |
| `feature/<name>` | New functionality (templates, parsers, graphs). |
| `fix/<name>` | Bug fixes. |
| `chore/<name>` | Dependencies, CI, tooling, cleanup. |
| `docs/<name>` | Documentation only. |

Keep branches small and short-lived, ideally merged within a few days. Branch from `master`, and rebase or merge `master` into your branch if it falls behind.

## Pull requests

1. Fork the project on [GitHub](https://github.com/hammackj/risu) (or branch directly if you have write access) and branch from `master`.
2. Make one commit per logical change, with a message that says what changed and why.
3. Add or update tests for anything non-trivial.
4. Run the suite locally (see below).
5. Open a PR **against `master`**. The `test` check must pass before it can be merged.
6. The maintainer merges with a **merge commit** so the individual commits are kept.

Never push directly to `master`, and never force-push it.

## Running the tests

```bash
bundle install
bundle exec rake test_sqlite
```

System dependencies: ghostscript and ImageMagick (for rmagick/gruff).

## Releases

`master` is protected, so a release goes through a PR like any other change.

1. Branch from `master` (for example `chore/release-X.Y.Z`), bump `VERSION` in `lib/risu/version.rb`, add a `# X.Y.Z` section to `docs/NEWS.markdown`, and commit.
2. Run `bundle exec rake release:prepare`. It runs the tests, builds `risu-X.Y.Z.gem`, and commits its SHA256/SHA512 checksums to `checksum/`.
3. Push the branch, open a PR against `master`, and merge it once CI passes.
4. On an up to date `master`, run `bundle exec rake release:publish`. It rebuilds the gem, checks it against the committed checksums, tags the merge commit `vX.Y.Z`, pushes the tag, and runs `gem push`. You need to be signed in to RubyGems (`gem signin`) with a key that has the push_rubygem scope.
5. The pushed tag starts the `Release` workflow. It runs the tests, checks that the tag matches `VERSION` and that the gem it builds matches the committed checksums, and publishes a GitHub release with the `.gem` and its checksums attached.

Gem builds are reproducible (RubyGems 3.6 or later), so the gem on RubyGems, the GitHub release and the checksums reviewed in the PR are the same file. `bundle exec rake release` prints these steps.

## Hotfixes

Branch `fix/<name>` from `master`, open a PR as normal, then tag a patch release. There is no separate hotfix branch.

## Security

Do not include real scan data, hostnames, credentials or client details in code, tests, fixtures, docs or commit messages. Use placeholder values such as `10.0.0.x` and `example.com`.
