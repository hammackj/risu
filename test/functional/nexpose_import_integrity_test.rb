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

# Malformed or truncated Nexpose Simple XML files must be rejected and must
# not leave a partial import behind.
class NexposeImportIntegrityTest < ActiveSupport::TestCase
	include Risu::Models

	TABLES = [Report, Host]

	VALID_XML = <<~XML
		<?xml version="1.0"?>
		<NeXposeSimpleXML version="1.0">
			<generated>20260101T000000000</generated>
			<devices>
				<device address="192.0.2.90">
					<fingerprint certainty="0.90">
						<description>Microsoft Windows Server 2019</description>
					</fingerprint>
				</device>
				<device address="192.0.2.91">
					<fingerprint certainty="0.80">
						<description>Ubuntu Linux 22.04</description>
					</fingerprint>
				</device>
			</devices>
		</NeXposeSimpleXML>
	XML

	def setup
		setup_test_database(false)
		@dir = Dir.mktmpdir('risu_nexpose_integrity')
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
		path = write('scan.xml', xml)
		before = table_counts

		assert_raises(Risu::Exceptions::InvalidDocument) do
			Risu::Parsers::Nexpose::NexposeDocument.new(path).parse
		end

		assert_equal before, table_counts
	end

	test "a complete document imports" do
		Risu::Parsers::Nexpose::NexposeDocument.new(write('scan.xml', VALID_XML)).parse

		assert_equal ["192.0.2.90", "192.0.2.91"], Host.order(:id).pluck(:ip)
		assert_equal "Microsoft Windows Server 2019", Host.order(:id).first.os
	end

	test "valid? accepts a NeXposeSimpleXML document and rejects other roots" do
		assert Risu::Parsers::Nexpose::NexposeDocument.new(write('ok.xml', VALID_XML)).valid?
		assert_equal false, Risu::Parsers::Nexpose::NexposeDocument.new(write('other.xml', VALID_XML.gsub("NeXposeSimpleXML", "Other"))).valid?
		assert_equal false, Risu::Parsers::Nexpose::NexposeDocument.new(File.join(@dir, 'missing.xml')).valid?
	end

	test "a document truncated after a complete device is rejected and rolled back" do
		assert_rejected_without_changes(VALID_XML[0...VALID_XML.index('<device address="192.0.2.91">')])
	end

	test "a document truncated in the middle of a device is rejected and rolled back" do
		assert_rejected_without_changes(VALID_XML[0...VALID_XML.index("Ubuntu")])
	end

	test "a document missing only the closing root tag is rejected and rolled back" do
		assert_rejected_without_changes(VALID_XML.sub("</NeXposeSimpleXML>", ""))
	end

	test "a document with mismatched tags is rejected and rolled back" do
		assert_rejected_without_changes(VALID_XML.sub("</fingerprint>\n\t\t</device>\n\t\t<device", "</fingerprnt>\n\t\t</device>\n\t\t<device"))
	end

	test "trailing content after the root element is rejected and rolled back" do
		assert_rejected_without_changes(VALID_XML + "<device/>")
	end

	test "the CLI exits non-zero for a truncated Nexpose document and imports nothing" do
		db = File.join(@dir, 'cli.db')
		config = write('risu.cfg', { "report" => { "author" => "TEST" }, "database" => { "adapter" => "sqlite3", "database" => db } }.to_yaml)
		scan = write('truncated.xml', VALID_XML[0...VALID_XML.index("Ubuntu")])

		out, status = run_risu(['--config-file', config, '--create-tables'], chdir: @dir)
		assert status.success?, out

		out, status = run_risu(['--config-file', config, scan], chdir: @dir)

		assert_equal false, status.success?, out
		assert_match(/Malformed XML/, out)

		require 'sqlite3'
		sqlite = SQLite3::Database.new(db)
		counts = %w[reports hosts].map { |t| sqlite.get_first_value("SELECT COUNT(*) FROM #{t}") }
		sqlite.close

		assert_equal [0, 0], counts
	end
end
