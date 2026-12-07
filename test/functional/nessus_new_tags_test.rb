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

# Unrecognized XML elements and host properties must be reported.
class NessusNewTagsTest < ActiveSupport::TestCase

	XML = <<~XML
		<?xml version="1.0"?>
		<NessusClientData_v2>
			<Policy><policyName>Synthetic</policyName></Policy>
			<Report name="synthetic">
				<ReportHost name="192.0.2.80">
					<HostProperties>
						<tag name="host-ip">192.0.2.80</tag>
						<tag name="synthetic-unknown-property">x</tag>
					</HostProperties>
					<ReportItem port="0" svc_name="general" protocol="tcp" severity="1" pluginID="990601" pluginName="Synthetic" pluginFamily="General">
						<plugin_name>Synthetic</plugin_name>
						<synthetic_unknown_element>y</synthetic_unknown_element>
						<synthetic_unknown_element>z</synthetic_unknown_element>
					</ReportItem>
				</ReportHost>
			</Report>
		</NessusClientData_v2>
	XML

	def setup
		setup_test_database(false)
		@dir = Dir.mktmpdir('risu_new_tags')
		@file = File.join(@dir, 'scan.nessus')
		File.write(@file, XML)
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	test "new_tags lists unknown elements and host properties once each" do
		doc = Risu::Parsers::Nessus::NessusDocument.new(@file)
		doc.parse

		assert_equal 2, doc.new_tags.size
		assert(doc.new_tags.any? { |t| t.include?("New XML element detected: synthetic_unknown_element") })
		assert(doc.new_tags.any? { |t| t.include?("New HostProperties attribute: synthetic-unknown-property") })
	end

	test "new_tags is empty for a document with only known tags" do
		doc = Risu::Parsers::Nessus::NessusDocument.new(XML.gsub(/^.*synthetic[-_]unknown.*\n/, ""))
		doc.parse

		assert_equal [], doc.new_tags
	end

	test "the CLI prints a summary by default and the full list with --debug" do
		app = Risu::CLI::Application.new

		out, = capture_io { app.parse_file(@file) }
		assert_match(/2 unrecognized XML element\(s\) or host propert\(ies\) found, run with --debug/, out)
		assert_no_match(/synthetic_unknown_element/, out)

		setup_test_database(false)
		app.instance_variable_get(:@options)[:debug] = true

		out, = capture_io { app.parse_file(@file) }
		assert_match(/New XML element detected: synthetic_unknown_element/, out)
		assert_match(/New HostProperties attribute: synthetic-unknown-property/, out)
	end
end
