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
require 'tmpdir'

# Selection and de-duplication in the real unsupported_software template.
class UnsupportedSoftwareDedupTest < ActiveSupport::TestCase
	include Risu::Models

	UNIX = 33850
	WINDOWS = 108797

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@hosts = (1..3).map { |n| Host.create!(:name => "192.0.2.#{n}", :ip => "192.0.2.#{n}", :start => Time.utc(2026, 11, 1)) }
		@template = Risu::Templates::UnsupportedSoftware.new
		@output_dir = Dir.mktmpdir('risu_unsupported_software')
	end

	def teardown
		FileUtils.rm_rf(@output_dir)
	end

	def plugin(id, name)
		Plugin.create!(:id => id, :plugin_name => name, :unsupported_by_vendor => true, :risk_factor => "Critical")
	end

	def finding(host, plugin_id, severity = 4)
		Item.create!(:host_id => host.id, :plugin_id => plugin_id, :port => 0, :severity => severity, :rollup_finding => false)
	end

	def host_map
		@template.plugin_host_map
	end

	def render
		output = File.join(@output_dir, "unsupported_software.pdf")
		manager = Risu::Base::TemplateManager.new("risu/templates")
		Risu::Base::Templater.new("unsupported_software", nil, output, manager).generate
		output
	end

	test "a specific Unix detection replaces the generic one on the same host" do
		plugin(UNIX, "Unix Operating System Unsupported Version Detection")
		plugin(990301, "VMware ESXi 6.5 Unsupported Version Detection")
		finding(@hosts[0], UNIX)
		finding(@hosts[0], 990301)

		assert_equal({ 990301 => [@hosts[0].id] }, host_map)
	end

	test "a specific Windows detection replaces the generic one on the same host" do
		plugin(WINDOWS, "Microsoft Windows Unsupported Version Detection")
		plugin(192782, "Microsoft Windows Server 2008 Unsupported Version Detection")
		finding(@hosts[0], WINDOWS)
		finding(@hosts[0], 192782)

		assert_equal({ 192782 => [@hosts[0].id] }, host_map)
	end

	test "the generic detection stays on hosts the specific detection does not cover" do
		plugin(UNIX, "Unix Operating System Unsupported Version Detection")
		plugin(990301, "VMware ESXi 6.5 Unsupported Version Detection")
		finding(@hosts[0], UNIX)
		finding(@hosts[1], UNIX)
		finding(@hosts[0], 990301)

		assert_equal({ UNIX => [@hosts[1].id], 990301 => [@hosts[0].id] }, host_map)
	end

	test "an unrelated unsupported application does not hide the generic Windows detection" do
		plugin(WINDOWS, "Microsoft Windows Unsupported Version Detection")
		plugin(990302, "Unrelated Unsupported Application")
		finding(@hosts[0], WINDOWS)
		finding(@hosts[0], 990302)

		assert_equal({ 990302 => [@hosts[0].id], WINDOWS => [@hosts[0].id] }.sort.to_h, host_map)
		assert File.exist?(render)
	end

	test "an unrelated unsupported application does not hide the generic Unix detection" do
		plugin(UNIX, "Unix Operating System Unsupported Version Detection")
		plugin(990303, "Apache Tomcat SEoL (8.5.x)")
		finding(@hosts[0], UNIX)
		finding(@hosts[0], 990303)

		assert_equal [@hosts[0].id], host_map[UNIX]
		assert_equal [@hosts[0].id], host_map[990303]
	end

	test "a Windows detection does not hide the generic Unix detection, or the reverse" do
		plugin(UNIX, "Unix Operating System Unsupported Version Detection")
		plugin(WINDOWS, "Microsoft Windows Unsupported Version Detection")
		plugin(990304, "Microsoft Windows XP Unsupported Installation Detection")
		plugin(990305, "Ubuntu 16.04 LTS SEoL")
		finding(@hosts[0], UNIX)
		finding(@hosts[0], 990304)
		finding(@hosts[1], WINDOWS)
		finding(@hosts[1], 990305)

		assert_equal [@hosts[0].id], host_map[UNIX]
		assert_equal [@hosts[1].id], host_map[WINDOWS]
	end

	test "a Windows application is not mistaken for a Windows release" do
		plugin(WINDOWS, "Microsoft Windows Unsupported Version Detection")
		plugin(990306, "Microsoft Windows Media Player Unsupported Version Detection")
		finding(@hosts[0], WINDOWS)
		finding(@hosts[0], 990306)

		assert_equal [@hosts[0].id], host_map[WINDOWS]
	end

	test "unrelated plugins are not affected" do
		plugin(990307, "Some Unsupported App")
		plugin(990308, "Another Unsupported App")
		finding(@hosts[0], 990307, 3)
		finding(@hosts[0], 990308, 3)

		assert_equal({ 990307 => [@hosts[0].id], 990308 => [@hosts[0].id] }, host_map)
	end

	test "plugins flagged unsupported_by_vendor are found even without a matching name" do
		plugin(990309, "Legacy Product Detection")
		finding(@hosts[0], 990309)

		assert_equal [990309], @template.active_plugins
	end

	test "findings with no matching plugin flag or name are not reported" do
		Plugin.create!(:id => 990310, :plugin_name => "Supported Product", :risk_factor => "High")
		finding(@hosts[0], 990310)

		assert_equal false, @template.report_data?
	end
end
