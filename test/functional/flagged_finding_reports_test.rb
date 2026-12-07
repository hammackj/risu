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

# actively_exploited and in_the_news must report the flagged scanner finding
# on the hosts that have it, before and after rollups, not the rollup's
# product-wide flag on every host with any finding in that product.
class FlaggedFindingReportsTest < ActiveSupport::TestCase
	include Risu::Models

	FLAGGED = 66932
	UNFLAGGED = 65995

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@flagged_host = Host.create!(:name => "192.0.2.1", :ip => "192.0.2.1", :start => Time.utc(2026, 11, 1))
		@other_host = Host.create!(:name => "192.0.2.2", :ip => "192.0.2.2", :start => Time.utc(2026, 11, 1))

		Plugin.create!(:id => FLAGGED, :plugin_name => "Oracle Java SE Multiple Vulnerabilities (June 2013 CPU)",
			:risk_factor => "Critical", :exploited_by_malware => true, :in_the_news => true, :exploit_available => true)
		Plugin.create!(:id => UNFLAGGED, :plugin_name => "Oracle Java SE Multiple Vulnerabilities (April 2013 CPU)",
			:risk_factor => "Critical", :exploited_by_malware => false, :in_the_news => false)

		Item.create!(:host_id => @flagged_host.id, :plugin_id => FLAGGED, :port => 0, :severity => 4, :rollup_finding => false)
		Item.create!(:host_id => @other_host.id, :plugin_id => UNFLAGGED, :port => 0, :severity => 4, :rollup_finding => false)
	end

	def run_java_rollup
		java = Risu::Parsers::Nessus::PostProcess::Java.new
		java.run
		rollup = Plugin.find(java.info[:plugin_id])
		assert_equal true, rollup.exploited_by_malware, "the rollup carries the product-wide flag"
		assert_equal true, rollup.in_the_news
	end

	# [plugin IDs, host IDs] a template reports.
	def reported(template, plugins_method)
		plugins = template.public_send(plugins_method)
		hosts = template.evidence.distinct.pluck(:host_id).sort
		[plugins.map(&:id).sort, hosts]
	end

	# Headings and text a template renders.
	def rendered(template)
		document = Prawn::Document.new
		template.output = document
		template.page_count = 1
		lines = []
		template.define_singleton_method(:text) { |value, *| lines << value.to_s }
		template.define_singleton_method(:heading2) { |value, *| lines << "## #{value}" }
		template.render(document)
		lines
	end

	{
		"actively_exploited" => [Risu::Templates::ActivelyExploited, :active_plugins],
		"in_the_news" => [Risu::Templates::InTheNews, :news_plugins]
	}.each do |name, (template_class, plugins_method)|
		test "#{name} reports only the flagged finding's host before rollups" do
			assert_equal [[FLAGGED], [@flagged_host.id]], reported(template_class.new, plugins_method)
		end

		test "#{name} reports only the flagged finding's host after the Java rollup" do
			run_java_rollup

			assert_equal [[FLAGGED], [@flagged_host.id]], reported(template_class.new, plugins_method)

			lines = rendered(template_class.new)
			assert_includes lines, "## #{Item.scrub_plugin_name(Plugin.find(FLAGGED).plugin_name)}"
			assert_equal false, lines.any? { |line| line.include?("Missing the latest Java") }, "the generic rollup must not be reported"
			assert lines.any? { |line| line.start_with?("1 ") && line.end_with?("found across 1 host.") }, lines.inspect
		end

		test "#{name} reports several flagged findings in one rollup on their own hosts" do
			Plugin.find(UNFLAGGED).update!(:exploited_by_malware => true, :in_the_news => true)
			run_java_rollup

			plugins, hosts = reported(template_class.new, plugins_method)
			assert_equal [UNFLAGGED, FLAGGED].sort, plugins
			assert_equal [@flagged_host.id, @other_host.id].sort, hosts

			template = template_class.new
			assert_equal [@flagged_host.id], template.evidence.where(:plugin_id => FLAGGED).distinct.pluck(:host_id)
			assert_equal [@other_host.id], template.evidence.where(:plugin_id => UNFLAGGED).distinct.pluck(:host_id)
		end
	end
end
