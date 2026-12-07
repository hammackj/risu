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

# The boolean plugin flags Nessus emits must be stored on import.
class NessusBooleanFlagsTest < ActiveSupport::TestCase
	include Risu::Models

	FLAGS = %w[potential_vulnerability exploited_by_nessus unsupported_by_vendor default_account]

	def setup
		setup_test_database(false)
	end

	# @param flags [Hash{String=>String}] flag element name => text; omitted flags are missing
	def import(flags, plugin_id: 990020, name: "Synthetic Neutral Check", severity: 3)
		elements = flags.map { |k, v| "<#{k}>#{v}</#{k}>" }.join("\n")

		Risu::Parsers::Nessus::NessusDocument.new(<<~XML).parse
			<?xml version="1.0"?>
			<NessusClientData_v2>
				<Policy><policyName>Synthetic</policyName></Policy>
				<Report name="synthetic">
					<ReportHost name="192.0.2.30">
						<HostProperties><tag name="host-ip">192.0.2.30</tag></HostProperties>
						<ReportItem port="0" svc_name="general" protocol="tcp" severity="#{severity}" pluginID="#{plugin_id}" pluginName="#{name}" pluginFamily="General">
							<plugin_name>#{name}</plugin_name>
							#{elements}
						</ReportItem>
					</ReportHost>
				</Report>
			</NessusClientData_v2>
		XML

		Plugin.find(plugin_id)
	end

	FLAGS.each do |flag|
		test "#{flag}=true is stored as true" do
			assert_equal true, import({ flag => "true" }).public_send(flag)
		end

		test "#{flag}=false is stored as false" do
			assert_equal false, import({ flag => "false" }).public_send(flag)
		end

		test "missing #{flag} is stored as nil" do
			assert_nil import({}).public_send(flag)
		end
	end

	test "an imported unsupported_by_vendor plugin with a neutral name is in the unsupported software report" do
		plugin = import({ "unsupported_by_vendor" => "true" })
		template = Risu::Templates::UnsupportedSoftware.new

		assert template.report_data?
		assert_includes template.active_plugins, plugin.id
	end
end
