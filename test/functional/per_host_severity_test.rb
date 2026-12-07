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
require 'csv'

# A rollup plugin can have a different severity on each host. CSV exports and
# per-severity summaries must use each host's own severity.
class PerHostSeverityTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@critical_host = Host.create!(:name => "192.0.2.1", :ip => "192.0.2.1", :start => Time.utc(2026, 11, 1))
		@medium_host = Host.create!(:name => "192.0.2.2", :ip => "192.0.2.2", :start => Time.utc(2026, 11, 1))

		Plugin.create!(:id => 66932, :plugin_name => "Oracle Java SE Multiple Vulnerabilities (June 2013 CPU)", :risk_factor => "Critical", :cvss_base_score => 10.0)
		Plugin.create!(:id => 65995, :plugin_name => "Oracle Java SE Multiple Vulnerabilities (April 2013 CPU)", :risk_factor => "Medium", :cvss_base_score => 5.0)

		# Critical on one host (on two ports), medium on the other.
		Item.create!(:host_id => @critical_host.id, :plugin_id => 66932, :port => 0, :severity => 4, :rollup_finding => false)
		Item.create!(:host_id => @critical_host.id, :plugin_id => 65995, :port => 8080, :severity => 2, :rollup_finding => false)
		Item.create!(:host_id => @medium_host.id, :plugin_id => 65995, :port => 0, :severity => 2, :rollup_finding => false)

		@java = Risu::Parsers::Nessus::PostProcess::Java.new
		@java.run

		@dir = Dir.mktmpdir('risu_per_host_severity')
		@manager = Risu::Base::TemplateManager.new("risu/templates")
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def render_csv(name)
		path = File.join(@dir, "#{name}.csv")
		Risu::Base::Templater.new(name, Report, path, @manager).generate
		CSV.read(path).drop(1).map { |row| [row[0], row[4], row[5]] }
	end

	# Lines the summary template writes for one severity section.
	def summary_lines(template_class, method, relation)
		template = template_class.new
		template.output = Prawn::Document.new
		lines = []
		template.define_singleton_method(:text) { |value, *| lines << value }
		template.send(method, relation, "Section", "#000000")
		lines
	end

	test "the rollup items carry each host's own severity" do
		rollup = Item.where(:plugin_id => @java.info[:plugin_id], :rollup_finding => true)

		assert_equal [[@critical_host.id, 4], [@medium_host.id, 2]], rollup.order(:host_id).pluck(:host_id, :severity)
	end

	test "host_findings_csv labels each host with its own severity" do
		name = @java.info[:item_name]

		assert_equal [["192.0.2.1", name, "Critical"], ["192.0.2.2", name, "Medium"]], render_csv("host_findings_csv")
	end

	test "host_findings_csv_older_than labels each host with its own severity" do
		name = @java.info[:item_name]

		assert_equal [["192.0.2.1", name, "Critical"], ["192.0.2.2", name, "Medium"]], render_csv("host_findings_csv_older_than")
	end

	test "a finding on several ports of a host is listed once with the highest severity" do
		Item.create!(:host_id => @critical_host.id, :plugin_id => 990601, :port => 80, :severity => 1, :plugin_name => "Synthetic Ports")
		Item.create!(:host_id => @critical_host.id, :plugin_id => 990601, :port => 443, :severity => 3, :plugin_name => "Synthetic Ports")
		Plugin.create!(:id => 990601, :plugin_name => "Synthetic Ports", :risk_factor => "High")

		rows = render_csv("host_findings_csv").select { |row| row[1] == "Synthetic Ports" }

		assert_equal [["192.0.2.1", "Synthetic Ports", "High"]], rows
	end

	test "hidden original findings are not exported" do
		names = render_csv("host_findings_csv").map { |row| row[1] }

		assert_equal false, names.any? { |name| name.to_s.start_with?("Oracle Java SE") }
	end

	test "the older_than CSV leaves out Low and informational findings" do
		Plugin.create!(:id => 990602, :plugin_name => "Synthetic Low", :risk_factor => "Low")
		Item.create!(:host_id => @critical_host.id, :plugin_id => 990602, :port => 0, :severity => 1, :plugin_name => "Synthetic Low")

		assert_equal false, render_csv("host_findings_csv_older_than").any? { |row| row[1] == "Synthetic Low" }
		assert_equal true, render_csv("host_findings_csv").any? { |row| row[1] == "Synthetic Low" }
	end

	[
		[Risu::Templates::FindingsSummary, :print_risk_summary, ""],
		[Risu::Templates::FindingsSummaryWithPluginID, :print_risk_summary_with_plugin_id, " - -99983"]
	].each do |template_class, method, suffix|
		test "#{template_class.name.split('::').last} counts only the section's severity" do
			rollup_name = Plugin.find(@java.info[:plugin_id]).plugin_name
			suffix = suffix.sub("-99983", @java.info[:plugin_id].to_s)

			assert_equal ["1 - #{rollup_name}#{suffix}"], summary_lines(template_class, method, Item.critical_risks_unique_sorted)
			assert_equal ["1 - #{rollup_name}#{suffix}"], summary_lines(template_class, method, Item.medium_risks_unique_sorted)
			assert_equal [], summary_lines(template_class, method, Item.high_risks_unique_sorted)
		end

		test "#{template_class.name.split('::').last} counts Low and informational sections" do
			Plugin.create!(:id => 990603, :plugin_name => "Synthetic Low", :risk_factor => "Low")
			2.times { |port| Item.create!(:host_id => @critical_host.id, :plugin_id => 990603, :port => port, :severity => 1) }
			Plugin.create!(:id => 990604, :plugin_name => "Synthetic Info", :risk_factor => "None")
			Item.create!(:host_id => @medium_host.id, :plugin_id => 990604, :port => 0, :severity => 0)

			low_suffix = suffix.empty? ? "" : " - 990603"
			info_suffix = suffix.empty? ? "" : " - 990604"

			assert_equal ["2 - Synthetic Low#{low_suffix}"], summary_lines(template_class, method, Item.low_risks_unique_sorted)
			assert_equal ["1 - Synthetic Info#{info_suffix}"], summary_lines(template_class, method, Item.info_risks_unique_sorted)
		end
	end
end
