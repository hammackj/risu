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

# FindingsTrend counts persistent and new findings without drawing anything;
# FindingsTrendGraph draws them.
class FindingsTrendTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)
		@tmpdir = Dir.mktmpdir

		host = Host.create!(:name => "192.0.2.1", :ip => "192.0.2.1")
		other = Host.create!(:name => "192.0.2.2", :ip => "192.0.2.2")
		Item.create!(:host_id => host.id, :plugin_id => 990801, :severity => 3, :port => 0)
		Item.create!(:host_id => host.id, :plugin_id => 990801, :severity => 3, :port => 443)
		Item.create!(:host_id => host.id, :plugin_id => 990802, :severity => 2, :port => 0)
		Item.create!(:host_id => other.id, :plugin_id => 990801, :severity => 3, :port => 0)
		Item.create!(:host_id => other.id, :plugin_id => 990803, :severity => 0, :port => 0)
		# Replaced by a rollup: counted with its original severity
		Item.create!(:host_id => other.id, :plugin_id => 990804, :severity => -1, :real_severity => 4, :port => 0)
	end

	def teardown
		FileUtils.rm_rf(@tmpdir)
	end

	def diff(*severities)
		path = File.join(@tmpdir, "shared_items_global.csv")
		File.write(path, "host,mac,plugin_name,severity,unpatch_since\n" + severities.map { |s| "192.0.2.1,,Finding,#{s},2024\n" }.join)
		path
	end

	test "counts persistent rows, and new findings as the rest of the current ones" do
		counts = Risu::Base::Engagement::FindingsTrend.new(path: diff(3, 2, 0)).call

		# Current: 990801 on two hosts, 990802 and the rolled up 990804; the
		# second 990801 port and the informational 990803 are not counted.
		assert_equal({ persistent: 2, new_findings: 2, current_total: 4 }, counts)
	end

	test "new findings never go below zero" do
		counts = Risu::Base::Engagement::FindingsTrend.new(path: diff(*[3] * 6)).call

		assert_equal 6, counts[:persistent]
		assert_equal 0, counts[:new_findings]
	end

	test "no diff file means no trend" do
		assert_nil Risu::Base::Engagement::FindingsTrend.new(path: nil).call
		assert_nil Risu::Base::Engagement::FindingsTrend.new(path: File.join(@tmpdir, "missing.csv")).call
		assert_nil Risu::Base::EngagementConfig.new("/nonexistent/path.yml").findings_trend_graph
	end

	test "the graph is a PNG drawn from the counts" do
		png = Risu::Graphs::FindingsTrendGraph.from_counts(:persistent => 2, :new_findings => 1).to_png

		assert_kind_of StringIO, png
		assert_equal "\x89PNG".b, png.read(4)
	end

	test "EngagementConfig draws the graph for its unmitigated_file" do
		file = File.join(@tmpdir, "risu_engagement.yml")
		File.write(file, "engagement:\n  unmitigated_file: \"#{diff(3)}\"\n")
		config = Risu::Base::EngagementConfig.new(file)

		assert_equal({ persistent: 1, new_findings: 3, current_total: 4 }, config.findings_trend)
		assert_equal "\x89PNG".b, config.findings_trend_graph.read(4)
	end
end
