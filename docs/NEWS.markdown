# News

# Unreleased

## Development

- The Windows patch rollup's plugin IDs and the root-cause mapping moved out of their post-processor classes into text files under `lib/risu/data/catalogs`, read by `Risu::Catalogs` (#170). The IDs, mappings and post-processors are unchanged.
- `EngagementConfig` keeps its methods but delegates CSV reading, the findings trend and host purging to `Risu::Base::Engagement::UnmitigatedFindingsReader`, `PhishingResultsReader`, `FindingsTrend` and `HostPurger`, and the trend chart to `Risu::Graphs::FindingsTrendGraph` (#173). `EngagementConfig#findings_trend` returns the counts behind the chart.
- `Risu::CLI::Application` keeps its methods but delegates the configuration file to `Risu::CLI::Configuration`, the command line switches to `Risu::CLI::Options` and database work to `Risu::CLI::Database` (#172). Switches, messages and exit statuses are unchanged.
- `Host` and `Item` queries and statistics moved into modules by responsibility under `lib/risu/models/host/` and `lib/risu/models/item/` (#171). The models' methods, constants and relation chaining are unchanged.
- `Host.unique_hosts_with_common_missing_patches` runs one query instead of one per host and rollup plugin (152 queries for 30 hosts and 5 rollups), and `Item.common_patch_risks`, `Item.critical_high_common_risks` and `Host.unique_hosts_with_critical_and_high` pluck IDs instead of loading whole findings. Their results are unchanged.
- The `Host` and `Item` charts, report text and tables moved into `Charts`, `Narrative` and `Tables` modules (#171). Charts are drawn by `Risu::Graphs::PieChart` and `BarChart` from count maps that their narratives also use: `Host.windows_client_os_counts` and `Host.other_os_counts`, and `Item.severity_counts`, `stig_severity_counts`, `exploitability_counts`, `findings_by_age_counts`, `top_hosts_by_finding_count` and `risks_by_service_counts`. The images and text are unchanged. The unused `Risu::Graphs::TopVulnGraph` and `WindowsOSGraph` files, which were never loaded, are removed.
- `Item.findings_by_age_graph` and `top_hosts_by_finding_count_graph` no longer load one plugin or host per row.

# 1.12.1 (December 2026)

## Fixes

- Windows servers that Nessus names after a client release (for example "Microsoft Windows 11" from a TCP/IP fingerprint, on a host whose SMB Product Version is 10.0.20348) are corrected to the product their SMB build proves, such as Windows Server 2022. This happens during the import, so re-parse to apply it, or run `Host.apply_smb_windows_builds!` in the console. Only builds that shipped as a single product are used (`Host::WINDOWS_NT10_BUILD_PRODUCTS`); builds shared by a client and a server release, such as 17763 and 26100, leave the name alone. Nessus's own name stays in the `operating-system` host property, and a name the build confirms or corrects counts as confidently identified.
- `unsupported_os_appendix_section` writes nothing when no host runs an unsupported OS, instead of a blank line, and returns whether it listed anything.

# 1.12.0 (December 2026)

## Upgrade Notes

- Hosts whose operating system Nessus identified with a confidence below 70 (`Host::OS_CONFIDENCE_THRESHOLD`) are no longer counted as a specific Windows version, AIX 5.x or FreeBSD 5.x. Re-parse a scan to apply this: databases parsed by earlier versions have no confidence score, so their hosts are placed by OS name as before. Unsupported OS lists and the Windows OS chart may show fewer hosts, and low-confidence Windows hosts move to "Other Windows".

## Features

- The parser stores the `operating-system-conf` and `operating-system-method` host properties. They are available as `Host#os_confidence`, `Host#os_method` and `Host#os_confident?`, and as the `Host.os_confident` and `Host.os_low_confidence` scopes.
- Unsupported Windows releases are also found from the Windows version a host reports over SMB (plugin 10785, `Host#smb_windows_version`), for hosts whose OS name does not place them: Nessus listed several possible operating systems, or a single low-confidence guess. `Host.unsupported_windows_by_smb` groups these hosts by release, and they are included in `Host.unsupported_os?`, the unsupported OS text, the `unsupported_os` report and the unsupported OS appendix. A version without a build number, such as the fixed 6.1.0 reported by Samba and macOS, is not treated as Windows. Hosts already flagged by one of Nessus's unsupported Windows plugins are not listed a second time.

## Fixes

- Unsupported OS reports no longer list a host as Windows Server 2008 (or another specific version) on the strength of a TCP/IP fingerprint guess. In one scan a host with only HTTP open was reported as Windows Server 2008 from a 56% confidence guess, while a host whose SMB version showed Windows Server 2012 R2 was missed because Nessus listed several possible operating systems for it.
- `Host.os_windows_me` matches Windows Millennium. It used to match Windows 98.

# 1.11.0 (December 2026)

## Upgrade Notes

- `actively_exploited` and `in_the_news` list the original Nessus findings by their own plugin names, only on the hosts that have them. After post processing they used to list rollups such as "Missing the latest Java Patches", so these reports may now show different finding names and fewer hosts.
- Missing report text fields in `risu.cfg` (`author`, `title`, `company`, `classification`, `network`, `owner`, `location`) are now `""` instead of `nil`. Custom templates that tested these for `nil` should test for an empty string.
- `--debug` prints a different summary of the database settings: settings that may hold secrets are listed by name only.
- `rake release` is replaced by `rake release:prepare` (on a release branch) and `rake release:publish` (on master after the release PR merges); see CONTRIBUTING.md. The `tag_and_bag`, `push`, `tweet` and `merge` tasks are gone.

## Security

- `--debug` no longer prints database credentials from a connection URL. It used to redact only a top-level `password` key, so a password in `url: mysql2://user:password@host/db` was printed. Debug output now shows only settings that hold no secrets (adapter, host, port, database, socket, encoding, pool, timeout), the URL without its user, password and query string, and the names but not the values of any other settings.

## Fixes

- `EngagementConfig#purge_hosts!` also deletes the attachments of the purged hosts' findings, which used to be left behind, and runs the whole purge in one transaction so a failure part way leaves the database unchanged.
- The patch management rating in the `graphs` report uses continuous percentage bands: under 6% is excellent, under 11% great, under 16% good, up to 20% fair, and above that poor. Fractional percentages such as 5.6% (one vulnerable host in 18) used to fall between the bands and be rated "poor", while the next sentence said patch management was working well. The rating and its explanation now always come from the same band. A database with no hosts is rated 0% instead of failing.
- The Windows OS chart (in `graphs`, `host_inventory`, `exec_summary` and `executive_summary_detailed`) counts each host once. Windows Server 2019 hosts used to be counted both as "Server 2019" and as "Other Windows", and the narrative left Server 2019 out, so its percentages didn't match the chart. The chart and narrative now share the same buckets, and the narrative includes Server 2019 and other Windows versions. The chart is only shown when there is at least one Windows server host.
- The authentication coverage chart and `authentication_summary` count every host. They used to count only hosts with a `Credentialed_Scan` property, so a host without it vanished from the totals and the chart could show 100% coverage while `host_inventory` reported unauthenticated hosts. All of them now count a host without the property as unauthenticated, a host with several properties once (authenticated if any of them is true), and ignore properties of deleted hosts.
- The anonymous SMB share helpers used by custom templates (`anon_smb_count`, `anon_smb_section`, `shares_section_has_findings?`) no longer report zero findings when one host has no `smb-login-used` property. A finding is now left out only when its output names the account the scan itself logged in with. Findings from hosts without that login information are kept.
- PDF reports no longer crash with `undefined method 'upcase' for nil` when `risu.cfg` leaves out the `report` section or some of its fields. The configuration was accepted as valid, but templates got `nil` for the missing title, classification and so on. The report text fields (`author`, `title`, `company`, `classification`, `network`, `owner`, `location`) now default to an empty string. Other values, such as lists of stakeholders, are unchanged.
- `actively_exploited` and `in_the_news` report the flagged scanner finding on the hosts that actually have it. After post processing they used to report the generic rollup, such as "Missing the latest Java Patches", on every host with any finding in that product, because a rollup carries the flags of all its source plugins. Both reports now use the original findings, including those a rollup replaced.
- The `default_credentials` report includes every plugin Nessus flags with `default_account`, not only a fixed list of 18 plugin IDs. A default login found by any other plugin used to produce "No default credentials were detected on the network." The list is still used for scans without the flag. Findings that a rollup replaced are reported under their own plugin.

## Development

- Removed the unmaintained `docker/` directory and the unused `test_data/` scratch directory.

# 1.10.0 (December 2026)

## Upgrade Notes

- `Report.scan_date` returns `nil` when no host has a scan start time. Custom templates should use `Report.scan_date_text(format)` instead of `Report.scan_date.strftime(format)`.
- `host_findings_csv` and `host_findings_csv_older_than` label each row with the host's own severity, one row per finding and host, ordered by severity.
- Nexpose Simple XML files are no longer imported; they are rejected as invalid documents.
- When a report is skipped for lack of data, an existing file at the output path is removed.

## Performance

- Rollup post processing works on the severity columns in SQL instead of loading every matching finding. Memory use no longer grows with the size of the findings' plugin output, and each rollup runs a handful of queries instead of one update per finding.

## Fixes

- The `top_25` report labels a finding exploitable from `exploit_available` instead of the descriptive `exploitability_ease` text, which rollups do not have. Exploitable rollups were shown as "No". The text is used only when `exploit_available` is unknown. New `Plugin#exploitable?` applies this rule.
- Exploit framework flags are read and written consistently. The columns are strings, and a value of `"false"` used to count as set, so the exploitability matrix and `exploitablity_summary` listed frameworks the scanner said were unavailable. Rollups stored their flags as `"t"`, which `actively_exploited` did not recognize, so it showed "N/A". Flags are now stored as `"true"` or `"false"`, and values written by older versions (`"t"` / `"f"`) are read correctly. Rollups recompute every flag, including `exploit_available`, `in_the_news` and `exploited_by_malware`, on each run, so a flag removed from the source plugins is cleared. The D2 Elliot flag and name are now stored on import. New helpers: `Plugin#exploit_frameworks`, `Plugin#exploit_framework?` and `Plugin.with_exploit_framework`.
- CSV exports and the findings summary reports use each host's own severity. A rollup can be Critical on one host and Medium on another, but `host_findings_csv` and `host_findings_csv_older_than` labeled every host with the rollup plugin's overall risk factor. `findings_summary` and `findings_summary_with_pluginid` listed the rollup under each severity with its total count across all severities. CSV rows are now ordered by severity, CVSS score, plugin and host address, and a finding reported on several ports of a host appears once with the highest severity. New `Item.host_findings` returns these rows.
- Reports no longer fail with `comparison of Host with Host failed` when a scan has both IPv4 and IPv6 hosts. `Host.sorted` now lists IPv4 hosts first and then IPv6 hosts, each in numeric order. Addresses that cannot be parsed come last instead of raising.
- Reports no longer crash with `NoMethodError` when the scan start time is unknown (an empty database, or a scan imported without `HOST_START`). `Report.scan_date` now returns `nil` in that case, and the new `Report.scan_date_text(format = nil, unknown: "Unknown")` gives display text. Templates show "Unknown" instead of inventing a date. Custom templates that call `Report.scan_date.strftime` should switch to `Report.scan_date_text(format)`.
- When a report is skipped because there is no matching data (for example `unsupported_software` after everything was remediated), a report left at the same output path by an earlier run is removed, so it cannot be mistaken for the current result. `Templater#generate` returns `:generated` or `:skipped`. A render that fails still keeps the previous report.
- Regenerating a CSV report keeps the existing file's permissions (and its group, where allowed). Since 1.9.0 a report restricted to `0600` became readable by other users (`0644` with the usual umask) when it was regenerated. New reports still get the normal permissions for a new file, and a report is owner-only while it is being written.
- Microsoft Teams findings 144813, 175408 and 179635 are rolled up only by the Teams rollup. They were also listed in the Windows and Office rollups, so a single Teams finding produced two active rollups and was counted twice.
- The `unsupported_software` report no longer hides the generic Windows or Unix "unsupported operating system" finding because an unrelated product on the same host is unsupported. The generic finding is now replaced only by a detection of a specific release of the same operating system (for example "Microsoft Windows Server 2008 Unsupported" or "VMware ESXi 6.5 Unsupported").
- The `unsupported_software` report now includes unsupported products whose findings a rollup post processor replaced. After `--post-process`, products such as unsupported Java used to disappear from the report because their findings were hidden behind a generic patch rollup. The report now selects findings by their original severity and lists them under their own plugin.
- A single command that imports scans and renders a report (`risu -t TEMPLATE -o FILE scan.nessus`) now imports and post processes the scans before rendering. The report used to be generated from the database as it was before the import, so a fresh database produced an empty report. If any file fails to import, no report is written and the CLI exits non-zero. An unknown template name is rejected before anything is imported. A file that crashes the importer no longer stops the remaining files from being imported, and an import into a database without tables again says to run `--create-tables`.

## Removed

- The unfinished Nexpose Simple XML parser is removed. It imported hosts but silently dropped every vulnerability, so a Nexpose scan looked like a clean assessment, and service fingerprints overwrote the host OS. Nexpose files are now rejected as invalid documents.

# 1.9.0 (December 2026)

## Upgrade Notes

- Templates and post processors in the current working directory are no longer loaded. Move them to `~/.risu/templates/` or pass `--template-path DIR`.
- The CLI exits non-zero on failures that used to exit 0. Scripts that ignored errors may now stop.
- CSV reports are quoted with Ruby's CSV library, and formula-like cells get a leading `'`. Custom CSV templates should use `@output.row [...]`.
- `risu.cfg` and engagement config files are loaded with `YAML.safe_load`. Aliases, Ruby object tags and malformed sections are rejected.

## Performance

- `host_summary` and `host_inventory` build their per-host tables from grouped queries instead of six or more queries per host.
- Added an index on `host_properties (host_id, name)`. New databases get it from `--create-tables`, and existing databases get it automatically on the next connection.

## Security

- CSV reports are written with Ruby's CSV library, so commas, quotes and line breaks in scanner data no longer break the column layout. They used to be replaced with `;` or spaces. Text cells that start with `=`, `+`, `-`, `@`, tab or carriage return get a leading `'`, so spreadsheets show them as text instead of running them as formulas. Custom CSV templates should write records with `@output.row [...]`. `@output.text` still writes raw lines.
- Risu no longer requires every `.rb` file in the current working directory at startup. Custom templates and post processors are loaded only from the packaged plugins, `~/.risu/templates/`, and directories given explicitly with the new `--template-path DIR` option.

## Fixes

- `risu.cfg` is loaded with `YAML.safe_load` and accepts unquoted dates and timestamps. Report values that are dates or numbers become text, so templates can use them. A configuration whose top level, `database` section or `report` section has the wrong structure exits with a clear error instead of a `NoMethodError`. The `report` section is now optional. Aliases and Ruby object tags are rejected.
- A host's risk score is now the sum over its original scanner findings, so a rolled-up vulnerability is no longer counted twice (once for the hidden original and once for its rollup). Host scores no longer change when rollups run.
- Unrecognized XML elements and host properties found during an import are reported again. The CLI prints a one-line count, and `--debug` prints the full list. `NessusDocument#new_tags` was never populated because of a typo.
- Each `EngagementConfig` gets its own deep copy of the defaults, so changing nested data such as campaigns or pen test findings on one instance no longer affects other instances. `DEFAULTS` is frozen. Loaded files are deep merged with the defaults, so a partial section such as `pen_test: { enabled: true }` keeps the defaults for its other keys.
- Engagement config files accept unquoted dates (`start_date: 2026-01-01`) and timestamps. They used to fail with `Psych::DisallowedClass`. The file is loaded with `YAML.safe_load`, so aliases, arbitrary Ruby object tags and a top level that is not a mapping are rejected.
- The CLI exits non-zero when it fails: report generation errors (for example an unwritable output path), unknown templates, invalid or missing configuration, invalid options, database errors, and failed connection tests. Error messages go to stderr. `--help`, `--version` and the list options still exit 0. `Templater#generate` now always re-raises render errors.
- Regenerating a CSV report replaces the file instead of appending to it. CSV reports are written to a temporary file and moved into place only when rendering succeeds, so a failed render keeps the previous report.
- Risk scores now take exploit availability into account. The exploit check compared a boolean to the string `"true"` and never matched, and its 0.6 multiplier would have lowered the score. Exploitable findings are now weighted by 1.5, and the formula is documented on `RiskScore.score`. Computing plugin risk scores no longer crashes on plugins that have no findings.
- `patch_age_priority`, `host_inventory`, the findings-by-age graph and the engagement findings-trend graph now include findings that a rollup post processor replaced. Previously these reports could say no critical or high findings existed after normal post processing. New `Item.original_findings` and `Item.with_original_severity` scopes select original scanner findings by their pre-rollup severity.
- Running post processing more than once no longer destroys the original severity of rolled up findings or adds duplicate rollup items. Each host has one rollup item per rollup plugin, updated in place, and duplicates left by earlier versions are removed. The downgrade post processor no longer brings back findings that a rollup has replaced.
- The `potential_vulnerability`, `exploited_by_nessus`, `unsupported_by_vendor` and `default_account` plugin flags are now stored on import. The `unsupported_software` report now finds plugins flagged `unsupported_by_vendor` even when their name does not say "Unsupported" or "SEoL".
- CDATA sections in `.nessus` files (for example in `plugin_output`) are imported instead of being dropped.
- Truncated or malformed `.nessus` and Nexpose Simple XML files are rejected instead of being partially imported. Each file is imported in a single transaction, so a parse or database error leaves the database unchanged, and the CLI exits non-zero when any file fails to import. The root element check no longer loads the whole file into memory.
- SQLite connections keep the adapter's journaling and synchronous settings. Risu used to set `journal_mode=OFF` and `synchronous=OFF`, which made rollback undefined and let an interrupted import corrupt the database.

# 1.8.6 (April 2026)

## Major Features

- **Engagement Configuration System** — New YAML-driven `risu_engagement.yml` for per-engagement report data (phishing campaigns, pen test findings, unmitigated findings, recommendations). Keeps engagement-specific data out of the templates. See `docs/risu_engagement.yml.example` for the full schema.
- **Unmitigated Findings Support** — Reads `shared_items_global.csv` from risu_db_diff to identify findings that persist across scan cycles. Top 10 by severity/host count shown in reports.
- **5 New Graphs** — Exploitability breakdown (pie), findings by patch age (bar), top hosts by finding count (bar), authentication coverage (pie), findings trend (persistent vs new from diff data).

## New Public Templates

- `unsupported_os` — Unsupported/EOL operating system report with per-OS host tables
- `unsupported_software` — EOL software report using `unsupported_by_vendor` flag and name matching
- `default_credentials` — Default credentials report with summary and per-finding host detail
- `insecure_windows_service_permissions` — Plugin 65057 detail report with remediation steps
- `winverifytrust` — CVE-2013-3900 report with registry fix, PowerShell, and GPO deployment steps
- `actively_exploited` — Findings flagged as exploited by malware in the wild
- `in_the_news` — High-profile vulnerabilities with media coverage
- `patch_age_priority` — Findings ranked by vulnerability age with bracket breakdown
- `host_inventory` — Full asset inventory with OS distribution, auth status, per-host finding counts
- `unmitigated_findings` — Cross-scan comparison report from risu_db_diff output

## Updated Templates

- `exploitablity_summary` — Added detailed exploitable findings section with affected hosts and exploit frameworks
- `technical_findings` — Added per-host rollup patch breakdown showing individual patches behind each rollup
- `host_findings_csv` — Now exports all severity levels (was Critical/High only). Fixed nil gsub crash.
- `graphs` — Added all 5 new graphs

## Postprocessors

- Added Microsoft Teams patch rollup (plugin_id: -99912)
- Added Vim patch rollup
- Updated plugin IDs for apache_log4j, microsoft_dot_net, microsoft_office, microsoft_windows_server, notepad_plus_plus, servu, ubuntu, wireshark
- Added root cause mappings: Server 2008 SEoL (192782), Server 2012 SEoL (192813), Debian 8 SEoL (201420)

## Unsupported OS Detection

- Added Windows Server 2012 and Server 2008 detection via both OS string and SEoL plugin IDs
- Added Debian 8 (201420), Ubuntu 14.04 (201408), Ubuntu 18.04 (201456) detection
- Added `unsupported_os_merged` helper to deduplicate hosts across detection methods
- Fixed quoting bug in Windows Server 2008 unsupported OS text
- Fixed "Janurary" typo in Windows 7/2008 unsupported OS text
- Updated appendix section to use merged detection for all OS entries

## Code Quality

- Replaced all `== nil` / `!= nil` with `.nil?` (109 instances)
- Replaced all `find_by_id(x)` with `find_by(:id => x)` (91 instances)
- Replaced `.length/.size/.count != 0` with `.any?`
- Replaced frozen string literals `= ""` with `String.new` (28 instances)
- Replaced bare `rescue` blocks with `rescue NoMethodError`
- Converted debug `puts` to `STDERR.puts`, removed debug output
- Fixed frozen string `<<` warnings in SAX listener and reference model
- Removed duplicate requires (logger, nokogiri) in risu.rb
- Replaced `exit` with `return` in plugin_summary template
- Updated stale HTTP URLs to HTTPS (GitHub, IBM, FreeBSD)
- Fixed `authenticated_count` to use HostProperty instead of plugin 19506
- Updated gemspec copyright to 2026

## Documentation

- Added comprehensive YARD documentation across 10 core files
- graph_template_helper: documented all 11 graph page methods
- host_template_helper: documented unsupported_os, unsupported_os_by_plugin_id, unsupported_os_merged
- scan_helper: documented scan_info_to_hash and authenticated_count
- shares_template_helper: documented all 8 methods
- malware_template_helper: documented all 8 methods
- post_process_base: documented class and all 10 public methods
- host.rb: documented 16 methods including new graph and unsupported OS methods
- item.rb: documented 7 methods including updated top_10_sorted sort logic
- plugin.rb: documented 5 methods including cvss accessors and graph methods
- reference.rb: documented reference_string and all 27 reference accessor methods
- engagement_config.rb: full YARD documentation on all public methods
- Cleaned up docs/todo.markdown — removed completed and stale items

## Dependencies

- Updated activerecord/activesupport constraint to `~> 7.2`
- Updated sqlite3 constraint to `~> 1.7`
- Updated nokogiri constraint to `~> 1.16`
- Updated prawn to 2.5.0 (font caching fix, improved glyph lookup)
- Updated concurrent-ruby to 1.3.6 (removed logger dependency)
- Updated yard to 0.9.38 (Ruby 3.5 compatibility)
- Updated prawn gemspec constraint to `~> 2.4`
- Updated concurrent-ruby gemspec constraint to `~> 1.3`
- Added csv gem dependency for Ruby 3.4+ compatibility
- Updated schema migration version from 4.2 to 7.0

## Tests

- Added 144+ new tests (265 -> 420+ total)
- New test files: graph_test, engagement_config_test, scan_helper_test, item_top10_test, new_templates_test, nessus_sax_listener_extended_test, postprocess_base_test, risk_score_test, root_cause_test, template_render_test, unsupported_software_dedup_test
- Tests for engagement config: confidentiality_level, purge_hosts (by mac/fqdn/ip/dedup/no-match), reports (string/hash format), csv_filtered/unfiltered, package flags
- Tests for unsupported software dedup: generic suppression, partial coverage, non-generic unaffected
- Tests for findings_by_age_graph: rollup inclusion via real_severity, low severity exclusion
- Tests validate all postprocessors respond to `run`, have valid plugin_ids arrays, no duplicates
- Tests validate all new templates load, render, produce output, and have required metadata

## Engagement Configuration Enhancements

- **Host Purging** — New `purge_hosts` section in engagement YAML to remove assessor machines by mac/fqdn/ip. Replaces external Rakefile functions. Cleans up items, host_properties, and patches.
- **Report Configuration** — New `reports` section with prefix, filtered/unfiltered template lists (with `package` flag per entry), and separate `csv_filtered`/`csv_unfiltered` sections.
- **Confidentiality Level** — New `confidentiality_level` field in engagement config (defaults to "Confidential").
- **Package Support** — Templates and CSVs can be flagged `package: true` for selective ZIP bundling.

## Graph Fixes

- Converted all 5 remaining PNG-file-writing graphs to in-memory StringIO streaming (stigs_severity, root_cause, windows_client_os, top_vuln, windows_os). No more stale `.png` files left on disk.
- Fixed `findings_by_age_graph` to include rolled-up constituent patches using `real_severity` for downgraded items (severity -1). Previously all rolled-up findings were invisible in the patch age chart.

## Unsupported Software Dedup

- Added deduplication logic to `unsupported_software` template: generic OS detection plugins (33850 Unix, 108797 Windows) are suppressed when a more specific plugin covers the same host (e.g., VMware ESXi detection). Generic plugin retained only for hosts not covered by a specific detection.

## Postprocessors

- Added 12 new root cause mappings:
  - Vendor Patch: Apache Log4j (-99930), Intel Management Engine (-99951), Microsoft Windows Server (-99926), SIGRed/CVE-2020-1350 (138554), Serv-U (-99996), Dell Client BIOS (-99918), Microsoft Teams (-99912), Nginx (-99914)
  - Configuration: Untrusted Office Macro Execution (123459), Intel BHI/CVE-2022-0001 (302873), QOTD Service Detection (10198), Apache Multiviews (10704)

## Bug Fixes

- Fixed `calculate_vulnerable_host_percent` and `calculate_overall_host_percent` mismatch — host count included common patches but percentage did not, causing inconsistent posture ratings in templates using both values
- Fixed `authentication_summary` crash when host_property references nonexistent host
- Fixed `host_findings_csv` and `host_findings_csv_older_than` nil gsub crash on plugins with no solution
- Fixed `plugin_summary` calling `exit` and killing the test runner / process
- Fixed `top_10_sorted` sorting by count only — now sorts by severity, CVSS, then count
- Fixed duplicate plugin IDs in AdobeAir postprocessor (73432, 73993, 74430, 66444, 66871)
- Fixed unsupported OS report showing Server 2012 twice (merged OS string and plugin detection)
- Fixed unsupported OS appendix showing Server 2008 twice (same merge fix)

# 1.8.4 (Feburary 6, 2020)
- A great deal of changes/bug fixes/post processing

# 1.8.3 (July 11, 2017)
- Updated PostProcessing plugin id's
- Added new PostProcessing plugin NormalizePluginNames
	- It removes most of the (STRING) things from plugin names, the list is still going,
		please submit issues for any that have been missed.
- Fixed #62, removed stacktrace from common error
- Close all other open issues, some were several years old
- Added basic Code of Conduct and Contributing guidelines

# 1.8.2 (July 6, 2017)
- Fixed documentation issue

# 1.8.1 (July 6, 2017)
- Updated PostProcessing plugins
- Fixed #107 where plugin_name was to short in the schema

# 1.8.0 (February 11, 2017)
- **Moved repo from http://github.com/arxopia/risu to http://github.com/hammackj/risu**
- **Upgraded to Rails 5**
- Added gem signing
- Lots of clean up for Rails 5 and Ruby 2.4
- Various improvements / fixes [@abenson]
- Post Processing Updates
	- Added 7-Zip
	- Added Foxit Phantom PDF
	- Added RealPlayer
	- Added Skype
	- Updated OpenSSH plugin list
	- Updated VMware ESXi plugin list
	- Updated Apple QuickTime
	- Updated Cisco AnyConnect
	- Updated Firefox
	- Updated Foxit Reader
	- Updated Google Chrome
	- Updated Java
	- Updated Libre Office
	- Updated Windows updates
	- Updated Wireshark

# 1.7.9 (July 1, 2016)
- Updated RootCauses
- Fixed issue #99 with the FindingsHost template enumerating the wrong findings. [@ghuisman]
- Fixed issue #94 Where some fields in the Schema were strings instead of bool [@abenson]

# 1.7.8 (June 25, 2016)
- Changed license from 3 clause BSD to MIT.

# 1.7.7 (June 25, 2016)
- **NOTICE** Only ruby-2.2.1 and above are supported now. Please upgrade.
- Merge pull request #90 to add a new Banner for the console from [abenson]
- Updated Java, Windows, ESXi post-processing plugin-ids
- Templates
	- Added a count of hosts on the host listings on the notable_detailed and technical_findings templates.
	- Added more fields to the host_findings_csv template.
- Loads of updates to the PostProcessing Plugins
- Some changes based on code climate reports

# 1.7.6 (December 02, 2015)
- **NOTICE** Upon next major release, "1.8.0" ruby-2.2.1+ will only be supported. This is due to rails5 dropping support for all previous versions. Risu 1.8.0 will be release shortly after rails5 with this change.
- **API CHANGES** Several APIs have been marked deprecated they will be moved in 1.8.0. Stubs will be left behind with warnings until 1.9.0. These changes are mostly to clean up the Models. Right now the models are very fat and interdependent on things they shouldn't. Some of the notable changes will be:
	- Graphs will be moved to Risu::Graphs
	- TemplateHelpers will be moved to Risu::TemplateHelpers
- When new tags are encountered they are reported after each file now, as a uniqued list. This removes the spam of new tags.
- Updated the dependent gems to the latest versions and removed exact version pinning.
	- rails 4.2.5
	- libxml-ruby 2.8.0
	- prawn 2.0.2
	- gruff 0.6.0
	- mysql2 0.4.2
	- rmagick 2.15.4
	- sqlite3 1.3.11
	- nokogiri 1.6.7
- Massive updates to unit tests
- Post Processing
	- Updated OpenSSH plugin list
	- Updated VMware ESXi plugin list
- Tons of minor tweaks and other changes

# 1.7.5 (November 6, 2015)
- Added initial test for HostProperties
- Added fixture for HostProperties testing
- Added VMware vCenter Post Processing
- Added VMware Player Post Processing
- Added WinSCP Post Processing
- Added non rounded risk % text methods
- Added SigPlus Pro post process
- Added epo HostProperty
- Updated Flash Player plugin list
- Updated Adobe Reader plugin list
- Updated Root Cause post processing
- Updated Windows Post Processing
- Updated Apache Post Processing
- Updated Java Post Processing
- Updated Item.notable_order_by_cvss_raw to pull in high findings if there are less than 10 critical findings
- Added new tags in_the_news, exploited_by_nessus, unsupported_by_vendor, default_account
- Downgraded FTP Privileged Port Bounce Scan to 0
- Added vSphere client post processing
- Added PCanywhere Post Processing
- Added Foxit Reader Post Processing
- Added Firefox Postprocessing
- Added VLC Post Processing
- Added a postprocess for downgrading plugins
- Added blackberry enterprise server Post Processing
- More support for windows 2003 unsupported
- Added DNS to the cvs output
- Added potentinal_vulnerability field
- Added support for unsupported windows 2003
- Test for potential_vunerability field
- Fixture for new field test
- Added docker container [jkordish]
- Added support for the agent field
- Added a default creds plugin

# 1.7.4 (January 25, 2015)
- Added New tags to the model Item
	- cm:compliance-reference
	- cm:compliance-see-also-
	- cm:compliance-solution
- Increased the database size of all cm:compliance tags from string to text

# 1.7.3 (January 8, 2015)
- Parser Optimizations by [@bluehavana]
- Renamed Attachment.type to Attachment.ttype, due to a rails naming issue
- Added SAX Parser tests for Attachments
- Rewrote the technical_findings template
- Template Helper
	- Added title method
	- Added definition method
- Fixed various bugs

# 1.7.2 (January 5, 2015)
- Updated Copyrights / etc
- Added VMware ESXi Post Processing
- Added DB2 Post Processing
- Updated Default Credential plugin list
- Updated many of the post processing plugins
- Models
	- HostProperty Model
		- UnsupportedProduct

# 1.7.1 (September 25, 2014)
- Updated Windows Patch Rollup
- Added CA Brightstor Arcserve Backup Rollup
- Updated the RootCause plug-ins list
- Updated some of the default credential plug-ins list
- Models
	- HostProperty Model
		- UnsupportedProduct:microsoft:windows_xp
		- UnsupportedProduct:microsoft:windows_2000

# 1.7.0 (September 12, 2014)
- Update Copyrights to 2014
- Wiki
	- New page for installing on [OSX]((https://github.com/hammackj/risu/wiki/OSX-Installation-Guide)
- Models
	- Host Model
		- Changed the field type of 'mac' from string to text to increase the size
		- windows_os_graph_has_data()
	- HostProperty Model
		- Added pcidss:insecure_http_methods tag
		- Added cpe-XXXX, where XXXX is a digit of the number of CPE found for that host.
		- Added LastUnauthenticatedResults tag
		- Added LastAuthenticatedResults tag
		- Added Credentialed_Scan tag
		- Added policy-used tag
		- Added KBXXXXXX tag, used for Microsoft patches
	- Plugin
		- Added exploited_by_malware
		- Added compliance
		- Added root_cause; This is a custom field which will be manually filled over time with the root_cause of
			the vulnerability, this data will be inserted with a post-processing plug-in
		- Added root_cause_graph()
		- Added root_cause_graph_text()
	- Item
		- Added exploitablity_matrix method, returns and formatted array of findings based on parameters.
		- Added calculate_vulnerable_host_percent_with_patches_applied method, which calculates the vulnerable host percent
			after removing all of the notable findings. This gives a sense of how the network would be after patching
		- Added risk_percent_patched_rounded_text
	- Reference
		- Added hp.
		- Added glsa.
		- Added freebsd.
		- *Experimental Post Processing*, Sums up the findings and removes the duplicates. This allows for cleaner
			authenticated reports. Very experimental at the moment, the are auto loaded from the same directories as templates
			for the time being
	- Use of the --post-process command line option will turn this on and off
	- Java Plugins
	- Adobe Reader plugins
	- Flash Player plugins
	- Serv-U plugins
	- Adobe Air plugins
	- OpenSSH plugins
	- Wireshark plugins
	- Oracle Database plugins
	- Shockwave Player plugins
	- Google Chrome plugins
	- CoreFtp plugins
	- FLEXNet plugins
	- PHP plugins
	- Apache plugins
	- HP System Management Homepage
	- OpenSSL Plugins
	- Windows OS plugins
	- RootCause processing, this adds a subjective root cause to every plugin that I have seen / had to time do.
- Renderers
	- Added support for CSV output check out the host_findings_csv.rb template for an example of how to do it
- Templates
	- Updated the default color scheme for graphs to look a little better
	- Templates will now be searched for in the current directory.
		- Templates will be searched for in the following places:
			- The risu template directory in $GEM_HOME/gems/risu-1.7.0/lib/risu/templates/
			- The current directory
			- The user directory of ~/.risu/templates/
	- Added host_findings_csv.rb template
	- Added "Failed compliance audits" template [abenson]
	- Added "Exploitablity Summary Report" template
	- Added "Talking Points Report" template
	- Added "Missing Root Cause Report" template
	- Templates must now specify their renderer :renderer => "PDF" or :renderer => "CSV" in the template_info section.
		This will break all templates until it is added.
	- Template Helper
		- Added a table method to generate a table in 1 line of code
		- Added a new_page method to create a page break in the report
		- Added other_os_graph_page, This generates a page for the PDF renderer with the
			other_os_graph and other_os_graph_text followed by a new_page
		- item_count_by_plugin_name
		- item_count_by_plugin_id
		- default_credentials_section
		- default_credentials_appendix_section
		- has_default_credentials?
		- default_credential_plugins
		- Added MalwareTemplateHelper, this is included by TemplateHelper. It provides:
			- malware_section()
			- malware_appendix_section()
			- conficker_section()
			- conficker_appendix_section()
			- conficker_count()
		- Added HostTemplateHelper, this is included by TemplateHelper. It provides:
			- unsupported_os_appendix_section()
			- unsupported_os()
		- Added GraphTemplateHelper, this is included by TemplateHelper. It provides:
			- other_os_graph_page()
			- windows_os_graph_page()
			- risks_by_severity_graph_page()
			- risks_by_service_graph_page()
			- root_cause_graph_page()
- Probably other things I forgot to track...

#1.6.3 (October 01, 2013)
- Rails 4.0 compatibility, backwards rails compatibility doesn't exist. You will need to update any plugins using old Rails APIs
- Support for Ruby less than 1.9.3 also doesn't exist
- Schema
	- Changed size of ServerPreferences.value to text instead of string. Pull Request from [alanjones]
	- Changed size of HostProperties.value to text instead of string. Pull Request from [@alanjones]
	- Changed size of References.value to text instead of string. Pull Request from [@alanjones]
- Models
	- Policy Model
		- Added policy_comments
	- HostProperty Model
		- Added patch-summary-total-cves
		- Added patch-summary-cve-num-{HASH}
		- Added patch-summary-cves-{HASH}
		- Added patch-summary-txt-{HASH}
	- Plugin Model
		- Added script_version
		- Added d2_elliot_name
		- Added exploit_framework_d2_elliot
	- Attachment Model ***NEW***
		- New Model for attachment meta-data
			- Please note this is just the hash of the attachment, the real attachment is not in the .nessus file.
- Templates
	- Added initial malicious process detection template based on plugin #59275,
		it is rough at the moment but good for viewing all the findings. It requires
		that local checks were run, for the plugin to fire during the Nessus scan.
- Wiki
	- New page for installing on [Kali Linux](https://github.com/hammackj/risu/wiki/Kali-Linux-Risu-Installation-Guide)
- Post Processing (Alpha Support)
	- Started to develop a method for doing post processing on all the findings
		- Initial RiskScore plugin to calculate a risk score for Plugins / Findings / Hosts

#1.6.2 (March 13, 2013)
- pci_compliance template - Corrected a bug that prevented it from working. Reported by [jkordish]
- Added Report.extra to contain any extra risu.config yaml settings to be passed to a report
	- Check for nil before using it!
	- It will contain all tags in the report: section of the config file

#1.6.1 (March 1, 2013)
- Models
	- Reference Model
		- Added usn
	- HostProperty Model ***NEW***
		- New model for each HostProperty off of ReportHost
		- The table is name / value for each property
		- All netstat / traceroute tags will be in this new table there can be up to 65k entries for each protocol and 255 traceroute entries per host

# 1.6 (February 27, 2013)
***Official support for Ruby versions less than 1.9.3 has been dropped due to Rails 4***

- Changed all copyright to Arxopia LLC. instead of myself for legal protection, **Nothing changes** the project will always be open source and free (as in cost)
- Fixed several missing requires for Sqlite3 and Rails
- Default template font size is now 10pt
- Added TemplateHelper mixin for templates to use. The goal is to abstract Prawn in-line code out of the templates over the next few releases to allow for dynamic output to different formats.Currently it adds the following methods to each template it is included in:
	- report_title(title, newline=false) #font size 24 + bold + center
	- report_subtitle(title, newline=false) #font size 18 + bold + center
	- report_author(author, newline=false) #font size 24 + bold + center
	- report_classification(classification=Report.classification.upcase, newline=true)
	- report_text(text, options={})
	- heading1 #font size 24 + bold
	- heading2 #font size 18 + bold
	- heading3 #font size 14 + bold
	- heading4 #font size 12 + bold
	- heading5 #font size 10 + bold
	- heading6 #font size 8 + bold
- Models
	- Reference Model
		- Added methods
			- reference_string #Returns a full string of all the references
			- reference_string_by(type) #Returns a string of all the references by type, Where type is the output of a Reference.type(ex. Reference.cve)
	- Host Model
		- Added methods
			- ip_list #Generates a list of hosts from the database, returns a string \n delimited
			- unsupported_os? #Checks to see if there was any unsupported OS in the scan
			- os_windows_8
			- not_os_windows_8
			- os_windows_2k12
			- not_is_windows_2k12
		- Changed the wording `other_os_graph_text` to indicate that its just a percentage of the non windows computers
		- Added 'bios_uuid' Property
	- Reference Model
		- Added cert-cc,
		- Added apple-sa
		- Added icsa
		- Added msvr
	- Plugin Model
		- cvss_base_score is now a float in the schema, this change should be transparent
			- When assigning to it, the value is converted to a float and when retrieving it, it is converted to a string.
	- Item Model
		- Added methods
			- medium_risks_by_host
			- low_risks_by_host
			- plugin
		- Rewrote the notable_order_by_cvss_raw
- Schema Changes
	- Added owner and visibility to the Policy Table
	- Added traceroute_hop_0-2 to the Host Properties
- Templates
	- notable
		- cleaned up and updated to use the TemplateHelper mixin
	- notable_detailed
		- cleaned up and updated to use the TemplateHelper mixin
		- the new reference helpers
		- host names are now show with ip addresses
	- technical_findings
		- cleaned up and updated to use the TemplateHelper mixin
		- new reference helpers
		- also fixed a bug with a trailing blank page
		- host names are now show with ip addresses
	- findings_summary
		- cleaned up and updated to use the TemplateHelper mixin
		- simplified the repeated code
	- ms_patch_summary
		- cleaned up and updated to use the TemplateHelper mixin
	- pci_compliance
		- cleaned up and updated to use the TemplateHelper mixin
	- template
		- cleaned up and updated to use the TemplateHelper mixin
- Wiki Pages
	- New page for installing on [Fedora](https://github.com/hammackj/risu/wiki/Fedora-Installation-Guide)
	- New page for installing on [CentOS](https://github.com/hammackj/risu/wiki/CentOS-Installation-Guide)
	- New page for installing on [Gentoo](https://github.com/hammackj/risu/wiki/Gentoo-Installation-Guide)
	- New page for installing on [ArchLinux](https://github.com/hammackj/risu/wiki/Arch-Linux-Install-Guide)

#1.5.3 (August 29, 2012)
- New Parsed Tags
	- cm_compliance_info
	- cm_compliance_actual_value
	- cm_compliance_check_id
	- cm_compliance_policy_value
	- cm_compliance_audit_file
	- cm_compliance_check_name
	- cm_compliance_result
	- cm_compliance_output
- Model Changes
	- Host
		- Added os_windows_98
		- Added not_os_windows_98
		- Added os_windows_95
		- Added not_os_windows_95
		- Added os_windows_me
		- Added not_os_windows_me
		- Updated the unsupported operating systems text to take into account these operating systems

#1.5.2 (July 30, 2012)
- New Parsed Tags
	- vmsa
	- cert-vu
- Model Changes
	- Reference Model
		- Added vmsa() method
		- Added cert_vu() method
- Switched from the 'mysql' gem to the 'mysql2' gem for better rails3 support with mysql databases
	- Note: **This means you need to specify mysql2 as the database adapter**
- Fixed Ticket #57, which had a sqlite specific query, breaking the query on MySql. Reported by Drew Brunson
- A few typos and spelling errors corrected
- Added some PRAGMA's that might speed up SQLite3 usage. If it is still to slow (on insert) It is recommended to use MySQL.

#1.5.1 (July 10, 2012)
- Host Model
  - top_n_vulnerable(n)
  - risks_by_host(n); updated the query critical instead of high
- Item Model
  - adjective_for_risk_text
  - risk_text
  - calculate_vulnerable_host_percent
- References Model
	- added iavb method
	- added iavt method
	- added cisco_sa method
	- added cisco_bug_id method
	- added cisco_sr method
	- added ics_alert method
- Lots of unit tests added along with travis-ci
- Fixed a divided by zero bug on all graphs related to Gruff on Ruby 1.9.3
- New Tags
	- pcidss_backup_files added to the Host Model
	- iavb added as a reference
	- iavt added as a reference
	- cisco-sa as a reference
	- cisco-bug-id as a reference
	- ics-alert as a reference
	- cisco-sr as a reference
	- always_run added to the Item Model (Related to a Registry Svc Check)
- Spell-checked all of the templates and fixed some spelling issues
- Added a template for the WSUS Patch Management Report Nessus Plugin ID: 58133
- In the -v, --version option displays the version of ruby and the version of rubygems
- Thank you to everyone that has submitted new tags/bug reports/etc
- Also Thank you for all the kind words related to the tool also.
- Known Issues
	- Sqlite3 is really slow when parsing, This seems to be a known Sqlite issue.
		I recommend using Mysql for the time being as the default database.

#1.5.0 (February 20, 2012)
- Updated the Item model to be compatible with Nessus 5.0
	- Added critical_risks()
	- Added critical_risks_unique()
	- Added critical to the Risks by Severity Graph
	- Everything that used High as its data now uses Critical
	- The new methods also have associated tests.
- Updated the Plugin model to be compatible with Nessus 5.0
	- Added critical_risks()
- Added New tags
	- Plugin Model
		- fname
	- Item Model
		- plugin_name (Not all plugins seem to support this XML struct yet, maybe nil at times; might add a fix up post processing like ips)
- Added new Methods to the Reference class for accessing references easier
	- cve
	- cpe
	- cwe
	- iava
	- msft
	- osvdb
	- owasp
	- cert
	- edb_id
	- rhsa
	- secunia
	- suse
- Added new methods to the Item class
	- stigs_severity_graph()
	- stig_findings()
	- all_risks_unique_sorted() from [aeriff] on github
- New Templates
	- stig_findings_summary - Quick summary of all the stig related findings by severity
- Template Updates
	- technical_findings - Added critical risks
	- exec_summary - added critical risks and a stig graph
	- findings_host - added critical and lowered the font sizes a bunch
	- notable_detailed - added critical and changed header to Notable
	- exec_summary_detailed - added critical risks
	- host_summary - added critical risks
	- graphs - added stig graph
	- host_summary - added critical risks and page numbers
	- Misc changes in other templates
- Added test::unit tests for most of the specs

#1.4.9 (January 23, 2012)
- Added a simple notable vulnerability template table report
- Added a detailed notable vulnerability template like the technical_findings report just limited to the top vulnerabilities up to 10
- API for the top 10 vulnerabilities can be found on the Item model
	- top_10_sorted_raw(), returns the top 10 vulnerabilities in an Array sorted in the form of [plugin_id, count]
	- top_10_sorted(), returns the top 10 vulnerabilities in an Array sorted in the form of [name, count]
	- top_10_table(output), inserts a table into the output parameter object with the top 10 data using the top_10_sorted() method
- All report template classification headers are forced upper case
- Added 6 PCI related fields
	- pcidss:directory_browsing
	- pcidss:known_credentials
	- pcidss:compromised_host:worm
	- pcidss:unprotected_mssql_db
	- pcidss:obsolete_software
	- pcidss:www:sql_injection
- Added New XML fields
	- exploit_framework_exploithub
	- exploithub_sku
	- stig_severity
- Item.risks_by_host now only returns High findings. New accessors for each level will be added for 1.5 with support for the next version of Nessus
- Fixed a bug on the exec_summary_detailed detailed report
- A quick reference for Microsoft findings can now be found in the Patch model,
You are able to get host_id, name(patch name, ie MS01-001), value (plugin_id)
- Please report any missing tags that risu outputs to jacob.hammack[@]hammackj[.]com, I expect a ton of Microsoft Patch tags missing

#1.4.8 (August 21, 2011)
- Fixed a gemspec dependency error reported by mlpotgieter
- Fixed a parser error related to Microsoft Bulletins report by stevelodin
- Added a Table for all host related patches, currently only has Microsoft Bulletins
You can access it via `Host.first.patches` or `Patch.all`
- Please report any missing tags that risu outputs to jacob.hammack[@]hammackj[.]com, I expect a ton of Microsoft Patch tags missing

#1.4.7 (August 13, 2011)
- Fixed issue #39 Ruby 1.8.7 Syntax error reported by mlpotgieter
- Ruby 1.8.7 will no longer be supported in v1.5, please upgrade your ruby installs.

#1.4.6 (July 12, 2011)
- Added pcidss:dns_zone_transfer to the Nessus parser
- Added pcidss:obsolete_operating_system to the Nessus parser
- Removed warnings about several Microsoft patch tags, not sure what to do with them at the moment.
- Added a user template directory. Risu will scan ~/.risu/templates for user templates.

#1.4.5 (July 4, 2011)
- Implemented an modular template system, **breaks all existing templates**.
	- All templates are now implemented as Ruby classes this allows them to be dynamically loaded and removes the need to type the entire path to the template
	- This allows me to implement rendering systems that will be able to write pdf/html/rtf/csv in the future without having to have templates for each type
- Updated the Severity Graph and added some auto generated text based on the graph percentages
- Added a method to generate text for the other_os_graph
- Added a method to generate text for the windows_os_graph
- Added some auto generated text for unsupported operating systems to put into a report.
- Added AIX named_scopes on the Host model (os_aix and not_os_aix)
- Unified the colors to be the same for all the graphs
- Added validation of the XML files for Nessus Documents
- Added 'system_type' field to the Nessus parser

#1.4.4 (May 28, 2011)
- NessusDB has been renamed to risu, NessusDB gem now install risu and warns you.
- Fixed a bug in --create-config, where tabs were being inserted with spaces
- Fixed a bug in load_config where the exception was not printed.
- Added more banners to the console for fun

#1.4.3 (May 23, 2011)

**This is the last release under the NessusDB name, I received a legal notice to change the name. They gave me a few weeks to change the name but I do not have a new name yet. If you have any suggestions please submit them to jacob.hammack[@]hammackj[.]com**

- Fixed small bug in Windows/Other OS graphs
- Increased the verboseness of Error messages Ticket #29
- Added named scopes off the Plugin class Ticket #34
- Added new PCI related HostProperties Ticket #35
	- New HostProperties attribute: pci-dss-compliance:
	- New HostProperties attribute: pcidss:compliance:failed
	- New HostProperties attribute: pcidss:compliance:passed
	- New HostProperties attribute: pcidss:deprecated_ssl
	- New HostProperties attribute: pcidss:expired_ssl_certificate
	- New HostProperties attribute: pcidss:high_risk_flaw
	- New HostProperties attribute: pcidss:medium_risk_flaw
	- New HostProperties attribute: pcidss:reachable_db
	- New HostProperties attribute: pcidss:www:xss
- Added more unit tests 91.7% code coverage for testing at the moment. Not including templates.

# 1.4.2 (May 13, 2011)

- Added a fix for all of the MSXX-XXX Host Properties tags that don't serve any purpose
- Added sqlite3 as an install dependency to help with sqlite usage
- Fixed a privately report bug with the *_risks_unique_sorted* functions not working on MySQL

# 1.4.1 (May 10, 2011)

- Fixed a issue with a nonexistent 'Critical' severity.
- Added VMware ESX to the Other OS graph Ticket #33
- windows_os_graph were using the wrong counters Ticket #32
- Updated the Prawn gem version to 0.11.1

# 1.4.0 (April 20, 2011)

- Added a --console option for creating a ActiveRecord console into the database
- Updated the parser to handle the new plugin_type field on the plugins table
- Fixed a issue with the parser where Nessus leaves the ip field blank for some reason but the name field is the ip. Validates the correctness of the ip and puts it in the ip field
- Added 'cpe' field from the updated Nessus XML
- Added 'plugin_type' field from the updated Nessus XML
- New Templates
	- Simple list of findings by host, in findings_host.rb [Ticket #27]

# 1.3.0 (March 4, 2011)
**Command line options have changed slightly, run risu -? for a full list of commands**

**The default config file name is now risu.cfg**

- New templates
	- Microsoft Patches Summary
	- Microsoft Update Enabled Summary
	- Sample Exec Summary
	- Host Summary
	- Findings Summary
	- Cover Sheet example
- Updated more yardoc documentation
- Reports
	- Set a default font size of 12
	- Set default margins of 50,75,50,75
	- Cleaned up the graphs to be a little easier to read
- Added significantly more error checking to the command line	application
- Updated the config file format to handle all of the report generation options as well as the database configuration options
- Added a command line option for passing it a config file to use instead of forcing the default ./risu.cfg
- Migrated to OptionParser Choice seems to be an abandoned gem with bugs
- Updated all the Migration code to use the new AR3 format

- Special thanks to **Ed Davison** for numerous bug reports and template testing.
- Special thanks to **Andrew Benson** for helping track down a major ActiveRecord bug.

# 1.2.0 (February 13, 2011)
**This update breaks all existing templates, included templates are updated**

- Preformed tons code clean up
- Fixed a ton of typos
- Removed the Findings class, please use the named scopes on each ActiveRecord object now
- All queries are now using ActiveRecord 3
	- Use named scope off each Model to access data
- Ported all the templates to use the new ActiveRecord3 style
- Solved some missing dependency issues that are now accounted for!

# 1.1.0 (October 22, 2010)
- Fixed a typo on the classification argument
- Added a assets report template
- Added a simple PCI/DSS compliance report template (Requires Nessus Professional Feed for the plugin)
- Updated the parser to take into account the new fields
	- HostProperties attribute: pci-dss-compliance
	- New XML element: exploitability_ease.
	- New XML element: cvss_temporal_vector.
	- New XML element: exploit_framework_core.
	- New XML element: cvss_temporal_score.
	- New XML element: exploit_available.
	- New XML element: exploit_framework_metasploit.
	- New XML element: metasploit_name
	- New XML element: exploit_framework_canvas
	- New XML element: canvas_package
- Updated technical findings template to account for the new exploitability values
- Fixed a bug with the way I was blacklisting the scan box

# 1.0.0 (October 8, 2010)
- Cleaned up more code
- Fixed a Mysql error for when the tables do not exist.

# 0.6.6 (October 4, 2010)
- Moved to prawn for pdf output
- added templates for the new prawn output
- added checks to warn when there are new xml tags
- moved everything into the risu executable
- cleaned up the code

# 0.6.5 (August 15, 2010)
- Initial public release
