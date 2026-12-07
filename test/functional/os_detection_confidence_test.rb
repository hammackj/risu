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

# OS names that Nessus guessed with low confidence must not place a host in a
# specific OS version, and the Windows version a host reports over SMB must be
# used when its OS name could not place it.
class OsDetectionConfidenceTest < ActiveSupport::TestCase

	def self.host_xml(ip, os, conf: nil, method: nil, smb_version: nil, unsupported_plugin_id: nil)
		properties = [%(<tag name="host-ip">#{ip}</tag>)]
		properties << %(<tag name="operating-system">#{os}</tag>) if os
		properties << %(<tag name="operating-system-conf">#{conf}</tag>) if conf
		properties << %(<tag name="operating-system-method">#{method}</tag>) if method

		item = ""
		if smb_version
			item = <<~ITEM
				<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="0" pluginID="10785" pluginName="Microsoft Windows SMB NativeLanManager Remote System Information Disclosure" pluginFamily="Windows">
					<plugin_name>Microsoft Windows SMB NativeLanManager Remote System Information Disclosure</plugin_name>
					<plugin_output>Nessus was able to obtain the following information about the host, by
			parsing the SMB2 Protocol's NTLM SSP message:

				Target Name: HOST
				NetBIOS Computer Name: HOST
				Product Version: #{smb_version}
				Version Source: NTLMSSP
			</plugin_output>
				</ReportItem>
			ITEM
		end

		if unsupported_plugin_id
			item += <<~ITEM
				<ReportItem port="0" svc_name="general" protocol="tcp" severity="4" pluginID="#{unsupported_plugin_id}" pluginName="Microsoft Windows Server Unsupported Version Detection" pluginFamily="Windows">
					<plugin_name>Microsoft Windows Server Unsupported Version Detection</plugin_name>
				</ReportItem>
			ITEM
		end

		<<~HOST
			<ReportHost name="#{ip}">
				<HostProperties>#{properties.join}</HostProperties>
				#{item}
			</ReportHost>
		HOST
	end

	XML = <<~XML
		<?xml version="1.0"?>
		<NessusClientData_v2>
			<Policy><policyName>Synthetic</policyName></Policy>
			<Report name="synthetic">
				#{host_xml("192.0.2.1", "Microsoft Windows Server 2008", conf: 56, method: "MLSinFP")}
				#{host_xml("192.0.2.2", "Microsoft Windows Server 2008 R2 Standard Service Pack 1\nMicrosoft Windows Server 2012 R2 Datacenter", conf: 59, method: "SinFP", smb_version: "6.3.9600")}
				#{host_xml("192.0.2.3", "Microsoft Windows Server 2012 R2 Standard", conf: 99, method: "MSRPC", smb_version: "6.3.9600")}
				#{host_xml("192.0.2.4", "Microsoft Windows XP Professional Service Pack 3")}
				#{host_xml("192.0.2.5", "Microsoft Windows 11 Enterprise", conf: 99, method: "MSRPC", smb_version: "10.0.22631")}
				#{host_xml("192.0.2.6", "Microsoft Windows Millennium Edition", conf: 95, method: "SMB")}
				#{host_xml("192.0.2.7", "Microsoft Windows Server 2019", conf: 70, method: "SinFP")}
				#{host_xml("192.0.2.8", "Microsoft Windows", conf: 50, method: "Misc", smb_version: "6.1.7601")}
				#{host_xml("192.0.2.9", "Cisco Catalyst 9200 Series Switches\nNutanix", conf: 59, method: "SinFP", smb_version: "6.1.0")}
				#{host_xml("192.0.2.10", "Microsoft Windows Server 2012 R2 Standard\nMicrosoft Windows 8.1", conf: 59, method: "SinFP", smb_version: "6.3.9600", unsupported_plugin_id: 192813)}
				#{host_xml("192.0.2.11", "Microsoft Windows Server 2019 Standard", conf: 56, method: "MLSinFP")}
			</Report>
		</NessusClientData_v2>
	XML

	def setup
		setup_test_database(false)
		@doc = Risu::Parsers::Nessus::NessusDocument.new(XML)
		@doc.parse
	end

	def host(ip)
		Host.find_by!(:ip => ip)
	end

	test "operating-system-conf and -method are stored, not reported as new tags" do
		assert_equal [], @doc.new_tags
		assert_equal 56, host("192.0.2.1").os_confidence
		assert_equal "MLSinFP", host("192.0.2.1").os_method
		assert_nil host("192.0.2.4").os_confidence
	end

	test "os_confident? follows the threshold and keeps hosts without a score" do
		refute host("192.0.2.1").os_confident?
		assert host("192.0.2.3").os_confident?
		assert host("192.0.2.7").os_confident?, "a score equal to the threshold is confident"
		assert host("192.0.2.4").os_confident?, "hosts parsed without a score keep their previous behaviour"
	end

	test "a low-confidence OS guess does not place a host in a Windows version" do
		assert_equal ["192.0.2.3"], Host.os_windows_2k12.pluck(:ip)
		assert_empty Host.os_windows_2k8.pluck(:ip)
		assert_includes Host.os_windows.os_windows_other.pluck(:ip), "192.0.2.1"
		assert_includes Host.os_windows.os_windows_other.pluck(:ip), "192.0.2.2"
	end

	test "hosts without a score are still placed by their OS name" do
		assert_equal ["192.0.2.4"], Host.os_windows_xp.pluck(:ip)
	end

	test "os_windows_me matches Windows Millennium, not Windows 98" do
		assert_equal ["192.0.2.6"], Host.os_windows_me.pluck(:ip)
		assert_empty Host.os_windows_98.pluck(:ip)
	end

	test "smb_windows_version reads the SMB Product Version" do
		assert_equal "6.3.9600", host("192.0.2.2").smb_windows_version
		assert_nil host("192.0.2.1").smb_windows_version
	end

	test "unsupported_windows_by_smb reports hosts the OS name could not place" do
		releases = Host.unsupported_windows_by_smb

		assert_equal ["6.1", "6.3"], releases.map { |r| r[:version] }
		assert_equal ["192.0.2.8"], releases[0][:hosts].map(&:ip)
		assert_equal "Windows 7 / Server 2008 R2", releases[0][:label]
		# 192.0.2.3 also reports 6.3, but its OS name already places it in Server 2012
		assert_equal ["192.0.2.2"], releases[1][:hosts].map(&:ip)
		assert_equal "Windows 8.1 / Server 2012 R2", releases[1][:label]
		assert_equal "October 2023", releases[1][:eol]
	end

	test "a 6.1.0 SMB version without a build (Samba, macOS) is not treated as Windows" do
		assert_equal "6.1.0", host("192.0.2.9").smb_windows_version
		refute_includes Host.unsupported_windows_by_smb.flat_map { |r| r[:hosts].map(&:ip) }, "192.0.2.9"
	end

	test "a host an unsupported Windows plugin flags is not also reported from its SMB version" do
		assert_includes Host.where(:id => Item.where(:plugin_id => 192813).select(:host_id)).pluck(:ip), "192.0.2.10"
		refute_includes Host.unsupported_windows_by_smb.flat_map { |r| r[:hosts].map(&:ip) }, "192.0.2.10"
	end

	test "os_windows_other includes low-confidence Windows hosts only" do
		other = Host.os_windows.os_windows_other.pluck(:ip)

		assert_includes other, "192.0.2.11"
		refute_includes other, "192.0.2.9", "a low-confidence non-Windows guess is not Windows"
		refute_includes other, "192.0.2.3"
	end

	test "the Windows chart counts a low-confidence Server 2019 guess as Other Windows" do
		# Server 2019: only 192.0.2.7, at the threshold. Other Windows: the
		# low-confidence guesses (.1, .2, .8, .10, .11) and Windows ME (.6).
		assert_equal({ "Server 2012" => 1, "Server 2019" => 1, "Other Windows" => 6 }, Host.windows_server_os_counts)
	end

	test "SMB-identified releases appear in the unsupported OS text" do
		assert Host.unsupported_os?
		assert_match(/1 host reported Windows version 6\.3 over SMB, which is Windows 8\.1 \/ Server 2012 R2/, Host.unsupported_os_windows)
		assert_no_match(/Windows Server 2008 is an unsupported/, Host.unsupported_os_windows)
	end
end
