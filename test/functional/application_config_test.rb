# Copyright (c) 2010-2026 Jacob Hammack.
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NON INFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.

require 'test_helper'

# Loading risu.cfg: accepted types and structure checks.
class ApplicationConfigTest < ActiveSupport::TestCase

	DATABASE = "database:\n  adapter: sqlite3\n  database: \":memory:\"\n"

	def setup
		@app = Risu::CLI::Application.new
	end

	def load(yaml)
		@app.load_config(yaml, true)
		[@app.database, @app.instance_variable_get(:@report)]
	end

	def assert_config_error(yaml, pattern)
		_out, err = capture_io do
			error = assert_raises(SystemExit) { load(yaml) }
			assert_equal 1, error.status
		end

		assert_match(pattern, err)
	end

	test "unquoted dates and numbers in the report section load as strings" do
		_db, report = load("report:\n  title: Assessment\n  date: 2026-01-15\n  reviewed: 2026-01-20 10:00:00\n  version: 2\n" + DATABASE)

		assert_equal "Assessment", report["title"]
		assert_equal "2026-01-15", report["date"]
		assert_equal "2026-01-20 10:00:00 UTC", report["reviewed"]
		assert_equal "2", report["version"]
	end

	test "empty report values become empty strings and lists are kept" do
		_db, report = load("report:\n  author:\n  stakeholders:\n    - a\n    - b\n" + DATABASE)

		assert_equal "", report["author"]
		assert_equal ["a", "b"], report["stakeholders"]
	end

	test "a missing report section loads with empty text fields" do
		db, report = load(DATABASE)

		assert_equal "sqlite3", db["adapter"]
		assert_equal Risu::CLI::Application::REPORT_TEXT_FIELDS.to_h { |field| [field, ""] }, report
	end

	test "missing report text fields default to empty strings and other values are kept" do
		_db, report = load("report:\n  title: Assessment\n  stakeholders:\n    - Alice\n    - Bob\n" + DATABASE)

		assert_equal "Assessment", report["title"]
		assert_equal "", report["classification"]
		assert_equal "", report["author"]
		assert_equal ["Alice", "Bob"], report["stakeholders"]
		assert_equal false, report.key?("reviewers"), "fields that are not text are not invented"
	end

	test "a Ruby object tag is rejected" do
		assert_config_error("report: !ruby/object:OpenStruct\n  table: {}\n" + DATABASE, /Tried to load unspecified class/)
	end

	test "aliases are rejected" do
		assert_config_error("base: &b\n  adapter: sqlite3\ndatabase: *b\n", /Error loading configuration/)
	end

	test "a database section that is a list is rejected with a clear message" do
		assert_config_error("database:\n  - sqlite3\n", /the database section must be a mapping/)
	end

	test "a missing database section is rejected" do
		assert_config_error("report:\n  title: x\n", /the database section must be a mapping.*got nothing/)
	end

	test "a report section that is not a mapping is rejected" do
		assert_config_error("report: just text\n" + DATABASE, /the report section must be a mapping/)
	end

	test "a top level that is not a mapping is rejected" do
		assert_config_error("- a\n- b\n", /must be a YAML mapping/)
	end

	test "the CLI exits non-zero with a configuration error for a list database section" do
		Dir.mktmpdir('risu_app_config') do |dir|
			config = File.join(dir, 'risu.cfg')
			File.write(config, "database:\n  - sqlite3\n")

			out, status = run_risu(['--config-file', config, '--test-connection'], chdir: dir)

			assert_equal false, status.success?
			assert_match(/Error loading configuration! - the database section must be a mapping/, out)
		end
	end
end
