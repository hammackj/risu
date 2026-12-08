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
require 'tmpdir'

# Configuration parses risu.cfg safely, without printing or exiting.
class CliConfigurationTest < ActiveSupport::TestCase
	Configuration = Risu::CLI::Configuration

	test "parse returns the database and normalized report sections" do
		config = Configuration.parse(<<~YAML)
			database:
			  adapter: sqlite3
			  database: a.db
			report:
			  title: Q4 Assessment
			  author:
			  network: 2026-01-02
			  stakeholders: [one, two]
		YAML

		assert_equal({ "adapter" => "sqlite3", "database" => "a.db" }, config.database)
		assert_equal "Q4 Assessment", config.report["title"]
		assert_equal "", config.report["author"]
		assert_equal "", config.report["company"]
		assert_equal "2026-01-02", config.report["network"]
		assert_equal ["one", "two"], config.report["stakeholders"]
	end

	test "parse rejects the wrong structure and unsafe YAML" do
		assert_raises(ArgumentError) { Configuration.parse("- a\n- b\n") }
		assert_raises(ArgumentError) { Configuration.parse("report:\n  title: x\n") }
		assert_raises(ArgumentError) { Configuration.parse("database:\n  adapter: sqlite3\nreport: [1]\n") }
		assert_raises(Psych::Exception) { Configuration.parse("database: &d\n  adapter: sqlite3\nother: *d\n") }
		assert_raises(Psych::Exception) { Configuration.parse("database: !ruby/object:Object {}\n") }
	end

	test "load reads a file and reports one that is missing" do
		Dir.mktmpdir do |dir|
			path = File.join(dir, "risu.cfg")
			assert_raises(Configuration::MissingFile) { Configuration.load(path) }

			File.write(path, "database:\n  adapter: sqlite3\n")
			assert_equal "sqlite3", Configuration.load(path).database["adapter"]
		end
	end

	test "create writes a blank configuration readable only by its owner" do
		Dir.mktmpdir do |dir|
			path = File.join(dir, "risu.cfg")
			Configuration.create(path)

			assert_equal 0o600, File.stat(path).mode & 0o777
			assert_equal Configuration::TEMPLATE, File.read(path)
			assert_equal [nil], YAML.safe_load(File.read(path)).fetch("database").values.uniq
		end
	end

	test "loggable_database_config shows safe settings and only names the rest" do
		shown = Configuration.loggable_database_config(
			"adapter" => "mysql2", "host" => "db.example.com", "password" => "hunter2",
			"username" => "risu", "url" => "mysql2://u:p@db.example.com:3307/x?ssl=1"
		)

		assert_equal "mysql2", shown["adapter"]
		assert_equal "mysql2://[REDACTED]@db.example.com:3307/x?[REDACTED]", shown["url"]
		assert_equal ["password", "username"], shown["other settings (not shown)"]
		refute_match(/hunter2|u:p/, shown.inspect)
	end
end
