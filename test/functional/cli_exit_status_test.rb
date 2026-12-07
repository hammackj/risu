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

# The CLI must exit non-zero whenever it fails, so automation does not treat
# a missing or stale report as a success. Runs the real CLI outside of the
# test environment.
class CLIExitStatusTest < ActiveSupport::TestCase

	def setup
		@dir = Dir.mktmpdir('risu_cli_exit')
		@config = File.join(@dir, 'risu.cfg')
		File.write(@config, {
			"report" => { "author" => "TEST", "title" => "TEST", "company" => "TEST", "classification" => "TEST" },
			"database" => { "adapter" => "sqlite3", "database" => File.join(@dir, 'risu.db') }
		}.to_yaml)

		out, status = risu('--config-file', @config, '--create-tables')
		assert status.success?, out
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def risu(*args)
		run_risu(args, chdir: @dir)
	end

	def write_failing_template
		custom = File.join(@dir, 'templates')
		FileUtils.mkdir_p(custom)
		File.write(File.join(custom, 'failing_csv.rb'), <<~RUBY)
			module Risu
				module Templates
					class FailingCSV < Risu::Base::TemplateBase
						def initialize
							@template_info = { :name => "failing_csv", :author => "test", :version => "0.0.1", :renderer => "CSV", :description => "Fails part way" }
						end

						def render(output)
							@output.row ["header"]
							raise "simulated template failure"
						end
					end
				end
			end
		RUBY
		custom
	end

	test "--help and --version exit successfully" do
		assert risu('--help')[1].success?
		assert risu('--version')[1].success?
	end

	test "a CSV report under a nonexistent directory exits non-zero" do
		output = File.join(@dir, 'missing', 'report.csv')
		out, status = risu('--config-file', @config, '-t', 'host_findings_csv', '-o', output)

		assert_equal false, status.success?, out
		assert_equal false, File.exist?(output)
	end

	test "a PDF report under a nonexistent directory exits non-zero" do
		output = File.join(@dir, 'missing', 'report.pdf')
		out, status = risu('--config-file', @config, '-t', 'host_summary', '-o', output)

		assert_equal false, status.success?, out
		assert_equal false, File.exist?(output)
	end

	test "a CSV report to a writable path exits successfully" do
		output = File.join(@dir, 'report.csv')
		out, status = risu('--config-file', @config, '-t', 'host_findings_csv', '-o', output)

		assert status.success?, out
		assert File.exist?(output)
	end

	test "a template that fails part way exits non-zero and leaves no partial report" do
		custom = write_failing_template
		output = File.join(@dir, 'failing.csv')

		out, status = risu('--template-path', custom, '--config-file', @config, '-t', 'failing_csv', '-o', output)

		assert_equal false, status.success?, out
		assert_match(/simulated template failure/, out)
		assert_equal false, File.exist?(output)
		assert_equal [], Dir.glob(File.join(@dir, '.failing.csv*'))
	end

	test "a template that fails part way keeps the previous report" do
		custom = write_failing_template
		output = File.join(@dir, 'failing.csv')
		File.write(output, "previous report\n")

		_out, status = risu('--template-path', custom, '--config-file', @config, '-t', 'failing_csv', '-o', output)

		assert_equal false, status.success?
		assert_equal "previous report\n", File.read(output)
	end

	test "an unknown template exits non-zero" do
		out, status = risu('--config-file', @config, '-t', 'no_such_template', '-o', File.join(@dir, 'x.pdf'))

		assert_equal false, status.success?, out
		assert_match(/does not exist/, out)
	end

	test "a malformed configuration file exits non-zero" do
		File.write(@config, "database: [unclosed\n")
		out, status = risu('--config-file', @config, '--test-connection')

		assert_equal false, status.success?, out
	end

	test "a nonexistent configuration file exits non-zero" do
		out, status = risu('--config-file', File.join(@dir, 'nope.cfg'), '--test-connection')

		assert_equal false, status.success?, out
	end

	test "an invalid option exits non-zero" do
		out, status = risu('--no-such-option')

		assert_equal false, status.success?, out
		assert_match(/invalid option/, out)
	end

	test "a missing option argument exits non-zero" do
		_out, status = risu('--config-file', @config, '-t')

		assert_equal false, status.success?
	end

	test "creating a config file that already exists exits non-zero" do
		_out, status = risu('--create-config-file', @config)

		assert_equal false, status.success?
	end

	test "creating tables that already exist exits non-zero" do
		out, status = risu('--config-file', @config, '--create-tables')

		assert_equal false, status.success?, out
	end

	test "--test-connection exits successfully for a working database" do
		out, status = risu('--config-file', @config, '--test-connection')

		assert status.success?, out
	end

	test "a Nexpose Simple XML file is rejected and nothing is imported" do
		scan = File.join(@dir, 'nexpose.xml')
		File.write(scan, <<~XML)
			<NeXposeSimpleXML version="1.0">
				<devices><device address="192.0.2.10">
					<fingerprint><description>Linux</description></fingerprint>
				</device></devices>
			</NeXposeSimpleXML>
		XML

		out, status = risu('--config-file', @config, scan)

		assert_equal false, status.success?, out
		assert_match(/Invalid Document/, out)

		db = SQLite3::Database.new(File.join(@dir, 'risu.db'))
		begin
			assert_equal 0, db.get_first_value("SELECT COUNT(*) FROM hosts")
		ensure
			db.close
		end
	end
end
