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

# A configuration the CLI accepts must be able to render reports, even when
# the report section, or some of its fields, is left out.
class CLIReportDefaultsTest < ActiveSupport::TestCase

	SCAN = <<~XML
		<?xml version="1.0"?>
		<NessusClientData_v2>
			<Policy><policyName>Synthetic</policyName></Policy>
			<Report name="synthetic">
				<ReportHost name="192.0.2.10">
					<HostProperties>
						<tag name="host-ip">192.0.2.10</tag>
						<tag name="HOST_START">Mon Jan  5 10:00:00 2026</tag>
					</HostProperties>
					<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="4" pluginID="990001" pluginName="Synthetic Critical" pluginFamily="Windows">
						<plugin_name>Synthetic Critical</plugin_name>
						<risk_factor>Critical</risk_factor>
					</ReportItem>
				</ReportHost>
			</Report>
		</NessusClientData_v2>
	XML

	def setup
		@dir = Dir.mktmpdir('risu_report_defaults')
		@database = { "adapter" => "sqlite3", "database" => File.join(@dir, 'risu.db') }
		@scan = File.join(@dir, 'scan.nessus')
		File.write(@scan, SCAN)
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def risu(*args)
		run_risu(args, chdir: @dir)
	end

	def render_with(config)
		path = File.join(@dir, 'risu.cfg')
		File.write(path, config.to_yaml)

		out, status = risu('--config-file', path, '--create-tables')
		assert status.success?, out
		out, status = risu('--config-file', path, @scan)
		assert status.success?, out

		output = File.join(@dir, 'summary.pdf')
		out, status = risu('--config-file', path, '-t', 'host_summary', '-o', output)
		[out, status, output]
	end

	{
		"no report section" => {},
		"an empty report section" => { "report" => {} },
		"a partial report section" => { "report" => { "title" => "Assessment" } }
	}.each do |description, report|
		test "host_summary renders with #{description}" do
			out, status, output = render_with({ "database" => @database }.merge(report))

			assert status.success?, out
			assert File.size?(output), out
			assert_no_match(/undefined method/, out)
		end
	end
end
