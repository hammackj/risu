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

Releases are cut from `master` by tagging. Do not use `rake release`, which pushes straight to `master`.

1. Open a PR that bumps `VERSION` in `lib/risu/version.rb` and adds the release notes to `docs/NEWS.markdown`.
2. Merge it once CI passes.
3. Tag the merge commit and push the tag:
   ```bash
   git checkout master && git pull
   git tag -a vX.Y.Z -m "version X.Y.Z"
   git push origin vX.Y.Z
   ```
4. The `Release` workflow runs the tests, checks that the tag matches `VERSION`, builds the gem, and publishes a GitHub release with the `.gem` and its SHA256/SHA512 checksums attached.

Publishing to RubyGems is a separate manual step: `gem push risu-X.Y.Z.gem`.

## Hotfixes

Branch `fix/<name>` from `master`, open a PR as normal, then tag a patch release. There is no separate hotfix branch.

## Security

Do not include real scan data, hostnames, credentials or client details in code, tests, fixtures, docs or commit messages. Use placeholder values such as `10.0.0.x` and `example.com`.
