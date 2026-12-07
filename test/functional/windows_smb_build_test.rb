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

# Nessus sometimes names a Windows server after a client release. The Windows
# build a host reports over SMB must correct the OS name when the build belongs
# to only one product, and leave it alone otherwise.
class WindowsSmbBuildTest < ActiveSupport::TestCase

	def self.host_xml(ip, os, conf: nil, method: nil, smb_version: nil)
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
				Product Version: #{smb_version}
				Version Source: NTLMSSP
			</plugin_output>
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
				#{host_xml("192.0.2.21", "Microsoft Windows 11", conf: 70, method: "SinFP", smb_version: "10.0.20348")}
				#{host_xml("192.0.2.22", "Microsoft Windows 10", conf: 75, method: "HTTP", smb_version: "10.0.20348")}
				#{host_xml("192.0.2.23", "Microsoft Windows 11 Enterprise", conf: 99, method: "MSRPC", smb_version: "10.0.26100")}
				#{host_xml("192.0.2.24", "Microsoft Windows 11 Enterprise", conf: 56, method: "SinFP", smb_version: "10.0.22631")}
				#{host_xml("192.0.2.25", "Microsoft Windows 11", conf: 70, method: "Misc", smb_version: "10.0.17763")}
				#{host_xml("192.0.2.26", "Microsoft Windows 11", conf: 56, method: "MLSinFP", smb_version: "10.0.19045")}
				#{host_xml("192.0.2.27", "Microsoft Windows Server 2016\nMicrosoft Windows 10", conf: 59, method: "SinFP", smb_version: "10.0.20348")}
				#{host_xml("192.0.2.28", "Linux Kernel 5.4", conf: 95, method: "SSH", smb_version: "10.0.20348")}
				#{host_xml("192.0.2.29", "Microsoft Windows 11", conf: 70, method: "SinFP")}
				#{host_xml("192.0.2.30", "Microsoft Windows Server 2022 Standard", conf: 99, method: "MSRPC", smb_version: "10.0.20348")}
			</Report>
		</NessusClientData_v2>
	XML

	def setup
		setup_test_database(false)
		Risu::Parsers::Nessus::NessusDocument.new(XML).parse
	end

	def host(ip)
		Host.find_by!(:ip => ip)
	end

	def nessus_os(ip)
		host(ip).host_properties.find_by!(:name => "operating-system").value
	end

	test "windows_product_for_smb_version names only builds that belong to one product" do
		assert_equal "Microsoft Windows Server 2022", Host.windows_product_for_smb_version("10.0.20348")
		assert_equal "Microsoft Windows 10", Host.windows_product_for_smb_version("10.0.19045")
		assert_equal "Microsoft Windows 11", Host.windows_product_for_smb_version("10.0.22631")

		# Shared by a client and a server release
		assert_nil Host.windows_product_for_smb_version("10.0.14393")
		assert_nil Host.windows_product_for_smb_version("10.0.17763")
		assert_nil Host.windows_product_for_smb_version("10.0.26100")

		# Not a 10.0 build, no build, unknown build, or not a version
		assert_nil Host.windows_product_for_smb_version("6.3.9600")
		assert_nil Host.windows_product_for_smb_version("10.0")
		assert_nil Host.windows_product_for_smb_version("10.0.99999")
		assert_nil Host.windows_product_for_smb_version("10.0.x")
		assert_nil Host.windows_product_for_smb_version(nil)
	end

	test "a server Nessus named Windows 11 or 10 is corrected from its SMB build" do
		assert_equal "Microsoft Windows Server 2022", host("192.0.2.21").os
		assert_equal "Microsoft Windows Server 2022", host("192.0.2.22").os

		assert_equal "Microsoft Windows 11", nessus_os("192.0.2.21"), "Nessus's name is kept in the operating-system property"
		assert_equal "10.0.20348", host("192.0.2.21").host_properties.find_by!(:name => Host::OS_FROM_SMB_BUILD_PROPERTY).value
	end

	test "corrected servers are not counted as Windows 11 or 10" do
		assert_equal ["192.0.2.23", "192.0.2.24", "192.0.2.25", "192.0.2.29"], Host.os_windows_11.order(:id).pluck(:ip)
		assert_equal ["192.0.2.26"], Host.os_windows_10.pluck(:ip)
	end

	test "a build shared by a client and a server release changes nothing" do
		assert_equal "Microsoft Windows 11 Enterprise", host("192.0.2.23").os
		assert_equal "Microsoft Windows 11", host("192.0.2.25").os
		assert_nil host("192.0.2.25").host_properties.find_by(:name => Host::OS_FROM_SMB_BUILD_PROPERTY)
	end

	test "a name the build confirms is kept and counts as confident" do
		assert_equal "Microsoft Windows 11 Enterprise", host("192.0.2.24").os
		assert host("192.0.2.24").os_confident?
		assert_includes Host.os_confident.pluck(:ip), "192.0.2.24"
	end

	test "a low-confidence guess the build contradicts is corrected and counts as confident" do
		assert_equal "Microsoft Windows 10", host("192.0.2.26").os
		assert host("192.0.2.26").os_confident?
	end

	test "several possible OS names are replaced by the product the build proves" do
		assert_equal "Microsoft Windows Server 2022", host("192.0.2.27").os
	end

	test "hosts that are not Windows or reported no SMB version are left alone" do
		assert_equal "Linux Kernel 5.4", host("192.0.2.28").os
		assert_nil host("192.0.2.28").host_properties.find_by(:name => Host::OS_FROM_SMB_BUILD_PROPERTY)
		assert_equal "Microsoft Windows 11", host("192.0.2.29").os
		assert_equal "Microsoft Windows Server 2022 Standard", host("192.0.2.30").os
	end

	test "apply_smb_windows_builds! corrects a database parsed before the import did it" do
		HostProperty.where(:name => Host::OS_FROM_SMB_BUILD_PROPERTY).delete_all
		host("192.0.2.21").update_columns(:os => "Microsoft Windows 11")
		host("192.0.2.26").update_columns(:os => "Microsoft Windows 11")

		assert_equal 2, Host.apply_smb_windows_builds!
		assert_equal "Microsoft Windows Server 2022", host("192.0.2.21").os
		assert_equal "Microsoft Windows 10", host("192.0.2.26").os
		assert_equal 0, Host.apply_smb_windows_builds!, "running it again changes nothing"
	end
end
