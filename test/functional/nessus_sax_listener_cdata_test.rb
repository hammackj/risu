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

# CDATA sections must be imported the same way as escaped text.
class NessusSaxListenerCdataTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)
	end

	def scan(plugin_output:, description:, solution:)
		<<~XML
			<?xml version="1.0"?>
			<NessusClientData_v2>
				<Policy><policyName>Synthetic</policyName></Policy>
				<Report name="synthetic">
					<ReportHost name="192.0.2.20">
						<HostProperties><tag name="host-ip">192.0.2.20</tag></HostProperties>
						<ReportItem port="0" svc_name="general" protocol="tcp" severity="2" pluginID="990010" pluginName="Synthetic" pluginFamily="General">
							<plugin_name>Synthetic</plugin_name>
							<description>#{description}</description>
							<solution>#{solution}</solution>
							<plugin_output>#{plugin_output}</plugin_output>
						</ReportItem>
					</ReportHost>
				</Report>
			</NessusClientData_v2>
		XML
	end

	def import(xml)
		Risu::Parsers::Nessus::NessusDocument.new(xml).parse

		item = Item.last
		[item.plugin_output, item.plugin.description, item.plugin.solution]
	end

	test "CDATA content is imported the same as equivalent escaped text" do
		escaped = import(scan(
			plugin_output: "review &lt;evidence&gt; &amp; more",
			description: "a &lt;b&gt; c",
			solution: "upgrade &amp; reboot"
		))

		setup_test_database(false)

		cdata = import(scan(
			plugin_output: "<![CDATA[review <evidence> & more]]>",
			description: "<![CDATA[a <b> c]]>",
			solution: "<![CDATA[upgrade & reboot]]>"
		))

		assert_equal ["review <evidence> & more", "a <b> c", "upgrade & reboot"], escaped
		assert_equal escaped, cdata
	end

	test "mixed text and CDATA sections are concatenated in order" do
		output, = import(scan(
			plugin_output: "before <![CDATA[<inside>]]> middle <![CDATA[second]]> after",
			description: "d",
			solution: "s"
		))

		assert_equal "before <inside> middle second after", output
	end

	test "text split across multiple SAX callbacks is preserved" do
		long = "line &amp; " + ("x" * 50_000) + " end"
		output, = import(scan(plugin_output: long, description: "d", solution: "s"))

		assert_equal "line & " + ("x" * 50_000) + " end", output
	end
end
