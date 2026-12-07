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
require 'csv'

# A single CLI invocation that imports scans and renders a report must render
# from the freshly imported (and post processed) data.
class CLIImportThenRenderTest < ActiveSupport::TestCase

	def scan_xml(ip, plugin_id, plugin_name)
		<<~XML
			<?xml version="1.0"?>
			<NessusClientData_v2>
				<Policy><policyName>Synthetic</policyName></Policy>
				<Report name="synthetic">
					<ReportHost name="#{ip}">
						<HostProperties>
							<tag name="host-ip">#{ip}</tag>
							<tag name="HOST_START">Mon Jan  5 10:00:00 2026</tag>
						</HostProperties>
						<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="4" pluginID="#{plugin_id}" pluginName="#{plugin_name}" pluginFamily="Windows">
							<plugin_name>#{plugin_name}</plugin_name>
							<risk_factor>Critical</risk_factor>
							<cvss_base_score>10.0</cvss_base_score>
						</ReportItem>
					</ReportHost>
				</Report>
			</NessusClientData_v2>
		XML
	end

	def setup
		@dir = Dir.mktmpdir('risu_import_render')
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

	def write(name, content)
		path = File.join(@dir, name)
		File.write(path, content)
		path
	end

	def csv_findings(path)
		CSV.read(path).drop(1).map { |row| [row[0], row[4]] }
	end

	test "importing into an empty database and rendering in one run includes the imported finding" do
		scan = write('scan.nessus', scan_xml('192.0.2.10', 990001, 'Synthetic Critical'))
		output = File.join(@dir, 'report.csv')

		out, status = risu('--config-file', @config, '-t', 'host_findings_csv', '-o', output, scan)

		assert status.success?, out
		assert_equal [['192.0.2.10', 'Synthetic Critical']], csv_findings(output)
	end

	test "importing into an existing database with post processing renders old and new data" do
		first = write('first.nessus', scan_xml('192.0.2.10', 990001, 'Synthetic First'))
		out, status = risu('--config-file', @config, first)
		assert status.success?, out

		second = write('second.nessus', scan_xml('192.0.2.11', 990002, 'Synthetic Second'))
		output = File.join(@dir, 'report.csv')

		out, status = risu('--config-file', @config, '--post-process', '-t', 'host_findings_csv', '-o', output, second)

		assert status.success?, out
		assert_equal [['192.0.2.10', 'Synthetic First'], ['192.0.2.11', 'Synthetic Second']].sort, csv_findings(output).sort
	end

	test "a failed import does not render a report and exits non-zero" do
		bad = write('bad.nessus', "<NessusClientData_v2><Report>")
		output = File.join(@dir, 'report.csv')

		out, status = risu('--config-file', @config, '-t', 'host_findings_csv', '-o', output, bad)

		assert_equal false, status.success?, out
		assert_match(/Not generating/, out)
		assert_equal false, File.exist?(output)
	end

	test "an unknown template is rejected before anything is imported" do
		scan = write('scan.nessus', scan_xml('192.0.2.10', 990001, 'Synthetic Critical'))

		out, status = risu('--config-file', @config, '-t', 'no_such_template', '-o', File.join(@dir, 'r.csv'), scan)

		assert_equal false, status.success?, out
		assert_no_match(/Parsing/, out)
	end

	test "a file that crashes the importer does not stop the remaining files" do
		bad = write('bad.nessus', "<NessusClientData_v2><Report>")
		good = write('good.nessus', scan_xml('192.0.2.10', 990001, 'Synthetic Critical'))

		out, status = risu('--config-file', @config, bad, good)

		assert_equal false, status.success?, out
		assert_match(/Finished parsing .*good\.nessus/, out)
		assert_match(/Failed to import 1 file/, out)

		db = SQLite3::Database.new(File.join(@dir, 'risu.db'))
		begin
			assert_equal 1, db.get_first_value("SELECT COUNT(*) FROM items")
		ensure
			db.close
		end
	end

	test "importing before the tables exist tells the user to create them" do
		FileUtils.rm_f(File.join(@dir, 'risu.db'))
		scan = write('scan.nessus', scan_xml('192.0.2.10', 990001, 'Synthetic Critical'))

		out, status = risu('--config-file', @config, scan)

		assert_equal false, status.success?, out
		assert_match(/--create-tables/, out)
	end
end
