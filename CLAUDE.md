# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Risu is a Nessus `.nessus` XML parser that converts scan data into an ActiveRecord database for vulnerability report generation. It supports SQLite and MySQL backends and generates PDF/CSV reports via a plugin-style template system.

## Common Commands

```bash
# Run all tests (SQLite in-memory)
rake test_sqlite

# Run a single test file
ruby -Itest test/unit/host_test.rb

# Build the gem
rake build

# Release (see CONTRIBUTING.md): on the release branch, then on master after the PR merges
rake release:prepare   # tests, build gem, commit checksums
rake release:publish   # verify gem against checksums, tag, push tag, gem push
```

**System dependencies**: ghostscript, ImageMagick (for rmagick/gruff)

## Architecture

**Entry point**: `bin/risu` → `Risu::CLI::Application`

**Key workflow**: Load YAML config → connect to DB via ActiveRecord → parse Nessus XML (SAX-based) → run post-processors → render reports via templates

**Core modules under `lib/risu/`**:

- **cli/application.rb** — The `risu` command: runs the switches, then import → post-process → render, and owns what is printed and the exit status. It delegates to **cli/configuration.rb** (`Configuration`: create/parse risu.cfg, report defaults, redacted debug output), **cli/options.rb** (`Options`: every switch; returns options and files or raises `Options::Halt`) and **cli/database.rb** (`Database`: connect, migrate, test; raises `Database::Error`). None of those print or exit
- **models/** — ActiveRecord models: `Host`, `Item`, `Plugin`, `Reference`, `Report`, `Policy`, etc. `host.rb` / `item.rb` hold only the associations; everything else is in modules by responsibility, extended onto the model so `Host.os_windows` and relation chaining (`Host.where(...).os_windows`) work as before:
  - **models/host/** — `Ordering` (numeric IP order), `OperatingSystemScopes` (OS filters, confidence), `OperatingSystemIdentification` (OS confidence, SMB version and build correction), `OperatingSystemCounts` (the count maps behind the OS charts and narratives, `unsupported_os?`), `AuthenticationCoverage`, `FindingStatistics`, `Narrative` (OS chart text, unsupported OS advisories), `Charts`
  - **models/item/** — `FindingQueries` (severity scopes, original vs active findings), `FindingStatistics` (rankings, vulnerable host percentages, `risk_band`, the counts behind the charts), `Narrative` (chart text, `RISK_BAND_TEXT`), `Tables` (top 10 and common patch rows and Prawn tables, `scrub_plugin_name`), `Charts`
  - Charts draw a count map or series from the statistics modules, and the narratives use the same one: add a statistic first, then the chart and text on top of it
- **parsers/nessus/** — SAX-based XML parser (`NessusDocument`, `NessusSaxListener`) for memory-efficient parsing of large scan files
- **parsers/nessus/postprocess/** — 30+ postprocessors that normalize parsed data (software detection, OS matching). Loaded dynamically via `PostProcessManager`
- **catalogs.rb** + **data/catalogs/** — Large plugin ID lists kept as text files (one ID per line, `#` comments): the Windows patch rollup's IDs in `windows_patches/` (read in the order of `Catalogs::WindowsPatches::SHARDS`) and the root-cause mapping in `root_causes/` (one file per cause, listed in `Catalogs::RootCauses::FILES`). To update a catalog, edit its file; a new file must also be added to the manifest. `MicrosoftWindowsPatches` and `RootCauses` read them, so their classes stay small
- **templates/** — 30+ Prawn-based PDF report templates. Loaded dynamically via `TemplateManager`. Custom templates can be added to `~/risu/templates/`
- **renderers/** — Output handlers: `PDFRenderer` (Prawn), `CSVRenderer`, `NilRenderer`
- **base/schema.rb** — Database schema definitions (migrations)
- **base/template_base.rb** — Base class all templates inherit from
- **base/engagement_config.rb** — Per-engagement YAML (`risu_engagement.yml`): defaults, file search, safe loading and the section accessors. Work on engagement data is delegated to **base/engagement/**: `UnmitigatedFindingsReader` (risu_db_diff CSV), `PhishingResultsReader`, `FindingsTrend` (persistent/new counts; drawn by `Graphs::FindingsTrendGraph`) and `HostPurger` (deletes `purge_hosts` matches and everything that belongs to them, in one transaction)
- **graphs/** — `Chart` (`PieChart`, `BarChart`): a Gruff chart from a title, a series of label/value pairs and colors, as PNG data; every model chart and `FindingsTrendGraph` use it

**Plugin architecture**: Both templates and post-processors are discovered and loaded dynamically at runtime, making the system extensible without modifying core code.

## Testing

- Framework: minitest + test-unit with SimpleCov coverage
- Tests in `test/unit/` (model tests) and `test/functional/` (integration tests including template rendering)
- Test database setup handled by `test_helper.rb` using SQLite in-memory
- Trunk-based: branch from `master` (`feature/*`, `fix/*`, `chore/*`, `docs/*`), open PRs against `master`, and include unit tests for non-trivial changes. See CONTRIBUTING.md
