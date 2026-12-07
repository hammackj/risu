# risu

[![Gem Version](https://badge.fury.io/rb/risu.svg)](https://rubygems.org/gems/risu)

Risu turns [Nessus](https://www.tenable.com/products/nessus) `.nessus` scan files into a SQLite or MySQL database and generates PDF and CSV reports from it: executive summaries, technical findings, per-host findings, patch and exploitability summaries, and more. Reports are plain Ruby templates, so you can write your own.

- [How it works](#how-it-works)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Templates](#templates)
- [Command reference](#command-reference)
- [Development](#development)
- [Contributing](#contributing)
- [Issues](#issues)

## How it works

1. **Import.** Risu parses one or more `.nessus` files with a streaming XML parser, so large scans don't need much memory, and stores hosts, findings, plugins and references in the database. Each file is imported in one transaction.
2. **Post-process (optional).** Rollup post-processors merge the many per-patch findings for a product (Windows, Java, Adobe, browsers and so on) into one finding per host, so reports list "Missing the latest Java patches" instead of dozens of separate advisories. The original findings stay in the database.
3. **Report.** A template queries the database and renders a PDF (with [Prawn](https://github.com/prawnpdf/prawn)) or a CSV file.

All scans imported into one database end up in the same reports, so use a separate database for each assessment.

## Installation

Risu needs **Ruby 3.2 or newer** (it is tested on 3.4), plus ImageMagick and Ghostscript for the graphs in PDF reports.

Debian / Ubuntu / Kali:

	$ sudo apt-get install ruby-full build-essential libmagickwand-dev ghostscript libsqlite3-dev pkg-config
	$ gem install risu

Fedora / RHEL:

	$ sudo dnf install ruby ruby-devel gcc gcc-c++ make ImageMagick-devel ghostscript sqlite-devel pkgconf
	$ gem install risu

Arch:

	$ sudo pacman -S ruby base-devel imagemagick ghostscript sqlite pkgconf
	$ gem install risu

macOS ([Homebrew](https://brew.sh)):

	$ brew install ruby imagemagick ghostscript pkg-config
	$ gem install risu

Run `risu --version` to check the install. To use MySQL instead of SQLite, also run `gem install mysql2` and set `adapter: mysql2` in your configuration.

### Verifying the gem

The SHA256 and SHA512 checksums of every release are committed in [`checksum/`](checksum) and attached to the [GitHub release](https://github.com/hammackj/risu/releases). Gem builds are reproducible, so the gem on RubyGems matches them byte for byte:

	$ gem fetch risu -v X.Y.Z
	$ sha256sum risu-X.Y.Z.gem
	$ cat checksum/risu-X.Y.Z.gem.sha256

## Quick start

Work in a separate directory, with its own database, for each assessment.

1. Create a configuration file. This writes `./risu.cfg`, readable only by you because it can hold database credentials:

		$ risu --create-config-file

2. Fill in the report and database details. The report values are printed on the reports; any you leave out are blank. For SQLite only `adapter` and `database` are needed:

		report:
		  author: Jane Analyst
		  title: Q4 Internal Vulnerability Assessment
		  company: Example Corp
		  classification: Confidential

		database:
		  adapter: sqlite3
		  database: assessment.db

3. Create the database tables:

		$ risu --create-tables

4. Import scans. `--post-process` runs the rollups after the import:

		$ risu --post-process internal.nessus external.nessus

5. Generate reports, choosing a template with `-t` and an output file with `-o`:

		$ risu -t exec_summary_detailed -o executive-summary.pdf
		$ risu -t technical_findings -o technical-findings.pdf
		$ risu -t host_findings_csv -o findings.csv

	You can also import and report in one command: `risu --post-process -t top_25 -o top25.pdf scan.nessus`. If any file fails to import, no report is generated and risu exits with status 1.

6. Explore the data. The console loads the ActiveRecord models (`Host`, `Item`, `Plugin`, `Report` and others); any SQL client works too:

		$ risu --console
		>> Item.critical_risks.count
		>> Host.sorted.map(&:ip)

## Templates

Risu ships with over 40 templates. List them, with descriptions, with:

	$ risu --list-templates

A few to start with:

| Template | Output |
| --- | --- |
| `exec_summary_detailed` | Detailed executive summary with graphs |
| `technical_findings` | Every finding with description, solution and affected hosts |
| `findings_host` | Findings grouped by host |
| `top_25` | The 25 critical remediations with the highest risk score |
| `exploitablity_summary` | Findings with public exploits, by framework |
| `actively_exploited` | Findings known to be exploited by malware |
| `host_findings_csv` | One CSV row per finding and host |

A report with nothing to show (for example `actively_exploited` when no finding is flagged) is skipped rather than written empty.

### Writing your own

A template is a Ruby class with some metadata and a `render` method. PDF templates draw with Prawn; CSV templates write rows. Both have full access to the database models.

```ruby
module Risu
	module Templates
		class CriticalHosts < Risu::Base::TemplateBase
			include TemplateHelper

			def initialize
				@template_info = {
					name: "critical_hosts",
					author: "you",
					version: "0.0.1",
					renderer: "PDF",
					description: "Hosts with critical findings"
				}
			end

			def render(output)
				heading1 "Hosts with critical findings"

				host_ids = Item.critical_risks.distinct.pluck(:host_id)
				Host.where(id: host_ids).each do |host|
					text "#{host.ip}  #{host.fqdn}"
				end
			end
		end
	end
end
```

Risu loads the built-in templates and post-processors, everything in `~/.risu/templates/`, and any directory passed with `--template-path` (which can be repeated):

	$ mkdir -p ~/.risu/templates
	$ cp critical_hosts.rb ~/.risu/templates/
	$ risu -t critical_hosts -o critical-hosts.pdf

**Templates are code.** Risu runs every `.rb` file in those directories, so only use directories you trust. It never loads code from the current working directory.

### Engagement-specific content

For data that changes with each engagement, such as phishing results, pen-test findings or recommendations, copy [`docs/risu_engagement.yml.example`](docs/risu_engagement.yml.example) into the assessment directory as `risu_engagement.yml` and enable the sections you need. Templates that support it pick it up automatically.

### Custom rollups

Post-processors subclass `Risu::Base::PostProcessBase` and list the Nessus plugin IDs to merge into one finding. See [`lib/risu/parsers/nessus/postprocess/`](lib/risu/parsers/nessus/postprocess) for examples, and `risu --list-post-process` for the ones available.

## Command reference

	Usage: risu [options] [files_to_parse]

| Option | Description |
| --- | --- |
| `files...` | Import one or more `.nessus` files. |
| `--post-process` | Run the rollup post-processors after the import. |
| `-t`, `--template NAME` | The template to render. |
| `-o`, `--output-file FILE` | Where to write the report. |
| `--template-path DIR` | Also load templates and post-processors from `DIR`. Can be repeated. |
| `--list-templates` | List the available templates. |
| `--list-post-process` | List the available post-processors. |
| `--config-file FILE` | Use `FILE` instead of `./risu.cfg`. |
| `--create-config-file [FILE]` | Write a blank configuration file (default `./risu.cfg`). |
| `--test-connection` | Check the database settings. |
| `--create-tables` | Create the database tables. |
| `--drop-tables` | Delete the tables and all their data. |
| `--console` | Open an interactive console with the database models loaded. |
| `-d`, `--debug` | More verbose output. Database credentials are never printed. |
| `-v`, `--version` | Show version information. |
| `-?`, `--help` | Show the help text. |

Risu exits with status 0 on success and 1 on any failure: a file that fails to import, an unknown template, a bad configuration or a report that can't be written.

## Development

	$ git clone https://github.com/hammackj/risu.git
	$ cd risu
	$ bundle install
	$ bundle exec rake test_sqlite

The tests use an in-memory SQLite database. To run one file:

	$ RISU_TEST_ENV=sqlite bundle exec ruby -Itest test/unit/host_test.rb

Release notes are in [`docs/NEWS.markdown`](docs/NEWS.markdown).

Risu is developed and maintained by Jacob Hammack. Parts of the code, tests and documentation are written with the assistance of [Claude Code](https://claude.com/claude-code). All changes are reviewed and approved by the maintainer.

## Contributing

Fork the project, make your change on a branch (`feature/*`, `fix/*`, `chore/*` or `docs/*`) and open a pull request against `master`. Please include tests for anything non-trivial. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and the release process.

## Issues

Please report bugs, questions and feature requests on the [GitHub issue tracker](https://github.com/hammackj/risu/issues).

## License

Risu is released under the [MIT License](LICENSE). Nessus is a registered trademark of Tenable, Inc.; risu is not affiliated with or endorsed by Tenable.
