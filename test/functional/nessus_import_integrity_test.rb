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

# Malformed or truncated .nessus files must be rejected and must not leave a
# partial import behind.
class NessusImportIntegrityTest < ActiveSupport::TestCase
	include Risu::Models

	TABLES = [Policy, Report, Host, Item, Plugin, HostProperty, Reference, ServerPreference]

	VALID_XML = <<~XML
		<?xml version="1.0"?>
		<NessusClientData_v2>
			<Policy>
				<policyName>Synthetic</policyName>
				<Preferences>
					<ServerPreferences>
						<preference><name>max_hosts</name><value>5</value></preference>
					</ServerPreferences>
				</Preferences>
			</Policy>
			<Report name="synthetic">
				<ReportHost name="192.0.2.10">
					<HostProperties>
						<tag name="host-ip">192.0.2.10</tag>
					</HostProperties>
					<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="4" pluginID="990001" pluginName="Synthetic One" pluginFamily="Windows">
						<plugin_name>Synthetic One</plugin_name>
						<risk_factor>Critical</risk_factor>
						<cve>CVE-2000-0001</cve>
					</ReportItem>
					<ReportItem port="80" svc_name="www" protocol="tcp" severity="2" pluginID="990002" pluginName="Synthetic Two" pluginFamily="Web">
						<plugin_name>Synthetic Two</plugin_name>
						<risk_factor>Medium</risk_factor>
					</ReportItem>
				</ReportHost>
			</Report>
		</NessusClientData_v2>
	XML

	def setup
		setup_test_database(false)
		@dir = Dir.mktmpdir('risu_import_integrity')
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def write(name, content)
		path = File.join(@dir, name)
		File.write(path, content)
		path
	end

	def table_counts
		TABLES.to_h { |model| [model.name, model.count] }
	end

	def assert_rejected_without_changes(xml)
		path = write('scan.nessus', xml)
		before = table_counts

		assert_raises(Risu::Exceptions::InvalidDocument) do
			Risu::Parsers::Nessus::NessusDocument.new(path).parse
		end

		assert_equal before, table_counts
	end

	test "a complete document imports" do
		Risu::Parsers::Nessus::NessusDocument.new(write('scan.nessus', VALID_XML)).parse

		assert_equal 2, Item.count
		assert_equal 1, Host.count
	end

	test "valid? accepts a NessusClientData_v2 document" do
		assert Risu::Parsers::Nessus::NessusDocument.new(write('scan.nessus', VALID_XML)).valid?
	end

	test "valid? rejects a document with a different root element" do
		doc = Risu::Parsers::Nessus::NessusDocument.new(write('scan.nessus', VALID_XML.gsub("NessusClientData_v2", "SomethingElse")))

		assert_equal false, doc.valid?
	end

	test "a document truncated after a complete ReportItem is rejected and rolled back" do
		truncated = VALID_XML[0...VALID_XML.index("</ReportHost>")]

		assert_rejected_without_changes(truncated)
	end

	test "a document truncated in the middle of a ReportItem is rejected and rolled back" do
		truncated = VALID_XML[0...VALID_XML.index("<risk_factor>Medium")]

		assert_rejected_without_changes(truncated)
	end

	test "a document missing only the closing root tag is rejected and rolled back" do
		assert_rejected_without_changes(VALID_XML.sub("</NessusClientData_v2>", ""))
	end

	test "a document with mismatched tags is rejected and rolled back" do
		assert_rejected_without_changes(VALID_XML.sub("</plugin_name>\n\t\t\t\t<risk_factor>Medium", "</plugin_nme>\n\t\t\t\t<risk_factor>Medium"))
	end

	test "an empty document is rejected" do
		assert_rejected_without_changes("")
	end

	test "trailing content after the root element is rejected and rolled back" do
		assert_rejected_without_changes(VALID_XML + "<ReportHost name=\"198.51.100.1\"/>")
	end

	test "undeclared namespace prefixes used by real scans do not reject the import" do
		xml = VALID_XML.sub("<risk_factor>Medium</risk_factor>", "<risk_factor>Medium</risk_factor>\n<cm:compliance-result>PASSED</cm:compliance-result>")

		Risu::Parsers::Nessus::NessusDocument.new(write('scan.nessus', xml)).parse

		assert_equal 2, Item.count
		assert_equal ["PASSED"], Item.where.not(:cm_compliance_result => nil).pluck(:cm_compliance_result)
	end

	test "Application#parse_file rejects a truncated document and leaves the database unchanged" do
		path = write('scan.nessus', VALID_XML[0...VALID_XML.index("</ReportHost>")])
		before = table_counts

		app = Risu::CLI::Application.new

		assert_raises(Risu::Exceptions::InvalidDocument) do
			capture_io { app.parse_file(path) }
		end

		assert_equal before, table_counts
	end

	test "Application#parse_file rolls back the import when a late database write fails" do
		path = write('scan.nessus', VALID_XML)
		before = table_counts

		doc = Risu::Parsers::Nessus::NessusDocument.new(path)
		def doc.fix_ips
			raise ActiveRecord::StatementInvalid, "simulated late write failure"
		end

		app = Risu::CLI::Application.new

		# The error reaches the caller (Application#run records the file as
		# failed and carries on with the others) after the rollback.
		Risu::Parsers::Nessus::NessusDocument.stub(:new, doc) do
			assert_raises(ActiveRecord::StatementInvalid) do
				capture_io { app.parse_file(path) }
			end
		end

		assert_equal before, table_counts
	end

	test "the CLI exits non-zero for a truncated document and imports nothing" do
		db = File.join(@dir, 'cli.db')
		config = write('risu.cfg', { "report" => { "author" => "TEST" }, "database" => { "adapter" => "sqlite3", "database" => db } }.to_yaml)
		scan = write('truncated.nessus', VALID_XML[0...VALID_XML.index("</ReportHost>")])

		out, status = run_risu(['--config-file', config, '--create-tables'], chdir: @dir)
		assert status.success?, out

		out, status = run_risu(['--config-file', config, scan], chdir: @dir)

		assert_equal false, status.success?, out
		assert_match(/Malformed XML/, out)

		require 'sqlite3'
		sqlite = SQLite3::Database.new(db)
		counts = %w[policies reports hosts items plugins].map { |t| sqlite.get_first_value("SELECT COUNT(*) FROM #{t}") }
		sqlite.close

		assert_equal [0, 0, 0, 0, 0], counts
	end
end
