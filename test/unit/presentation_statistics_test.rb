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

# The charts and their narratives draw the same statistics: the count maps
# and series are tested here, the charts only for drawing what they are given.
class PresentationStatisticsTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)
		Report.title = "Synthetic Network"

		oses = ["Microsoft Windows XP Professional", "Microsoft Windows 10 Pro", "Microsoft Windows 10 Enterprise", "Microsoft Windows 11 Pro",
			"Linux Kernel 5.4", "Linux Kernel 4.19", "Linux Kernel 6.1", "AIX 5.3", "Cisco IOS 15", "Something Else"]
		@hosts = oses.each_with_index.map do |os, n|
			Host.create!(:name => "host#{n}.example.com", :ip => "192.0.2.#{n + 1}", :os => os)
		end

		Plugin.create!(:id => 990701, :plugin_name => "Old Exploitable", :exploit_available => true, :vuln_publication_date => Date.new(2020, 1, 1), :stig_severity => "I")
		Plugin.create!(:id => 990702, :plugin_name => "Recent", :vuln_publication_date => Date.new(2026, 11, 1), :stig_severity => "II")
		Plugin.create!(:id => 990703, :plugin_name => "Undated")

		[[0, 990701, 4, "cifs"], [0, 990702, 3, "www"], [1, 990701, 4, "cifs"], [1, 990703, 3, "www"],
			[1, 990702, 2, "www"], [2, 990702, 1, "ssh"], [4, 990703, 0, "ssh"]].each do |host, plugin, severity, svc|
			Item.create!(:host_id => @hosts[host].id, :plugin_id => plugin, :severity => severity, :port => 0, :svc_name => svc)
		end
	end

	test "windows_client_os_counts lists every client version, zeros included" do
		assert_equal({ "XP" => 1, "Vista" => 0, "7" => 0, "8" => 0, "10" => 2, "11" => 1 }, Host.windows_client_os_counts)
		assert Host.windows_client_os_graph_has_data?
	end

	test "other_os_counts lists every non-Windows bucket, zeros included" do
		counts = Host.other_os_counts

		assert_equal Host::OTHER_OS_BUCKETS.map(&:first), counts.keys
		assert_equal 3, counts["Linux"]
		assert_equal 1, counts["AIX"]
		assert_equal 1, counts["Cisco IOS"]
		assert_equal 0, counts["FreeBSD"]
		assert Host.other_os_graph_has_data?
	end

	test "the client OS narrative reports the counts the chart draws" do
		text = Host.windows_client_os_graph_text

		assert_match(/Synthetic Network/, text)
		assert_match(/^25% \(1\) of the network is Windows XP\.$/, text)
		assert_match(/^50% \(2\) of the network is Windows 10\.$/, text)
		assert_no_match(/Windows Vista/, text)
	end

	test "the non-Windows narrative reports percentages of the same counts" do
		total = Host.other_os_counts.values.sum
		text = Host.other_os_graph_text

		assert_match(/#{(3.0 / total * 100).to_i}% of the non-windows network are running an Linux based/, text)
		assert_match(/AIX 5\.x is an unsupported operating system/, text)
		assert_no_match(/FreeBSD based/, text)
	end

	test "without hosts the narratives carry no percentages and there is no chart data" do
		Item.delete_all
		Host.delete_all

		refute Host.windows_client_os_graph_has_data?
		refute Host.other_os_graph_has_data?
		assert_no_match(/%/, Host.windows_client_os_graph_text)
		assert_no_match(/%/, Host.other_os_graph_text)
	end

	test "severity, STIG and exploitability counts" do
		assert_equal({ "Critical" => 2, "High" => 2, "Medium" => 1, "Low" => 1 }, Item.severity_counts)
		assert_equal({ "Cat I" => 2, "Cat II" => 3, "Cat III" => 0 }, Item.stig_severity_counts)
		assert_equal({ :exploitable => 2, :not_exploitable => 4 }, Item.exploitability_counts)
	end

	test "findings_by_age_counts counts each dated critical or high plugin once" do
		counts = Item.findings_by_age_counts(Date.new(2026, 12, 7))

		assert_equal ["<3mo", "3-6mo", "6mo-1yr", "1-3yr", ">3yr"], counts.keys
		assert_equal({ "<3mo" => 1, "3-6mo" => 0, "6mo-1yr" => 0, "1-3yr" => 0, ">3yr" => 1 }, counts)
	end

	test "top_hosts_by_finding_count labels hosts by IP, most findings first" do
		assert_equal [["192.0.2.2", 3], ["192.0.2.1", 2]], Item.top_hosts_by_finding_count(2)
	end

	test "top_hosts_by_finding_count skips findings of hosts that no longer exist" do
		3.times { Item.create!(:host_id => 999_999, :plugin_id => 990702, :severity => 2, :port => 0) }

		assert_equal ["192.0.2.2", "192.0.2.1"], Item.top_hosts_by_finding_count(3).map(&:first)
	end

	test "risks_by_service_counts counts every finding of each service" do
		assert_equal({ "www" => 3, "cifs" => 2, "ssh" => 2 }, Item.risks_by_service_counts.to_h)
	end

	test "risk_band and its text follow the vulnerable host percentage" do
		{ 0 => :excellent, 5 => :excellent, 6 => :great, 10 => :great, 12 => :good, 15 => :good, 16 => :fair, 20 => :fair, 20.5 => :poor, 80 => :poor }.each do |percent, band|
			assert_equal band, Item.risk_band(percent), "#{percent}%"
			assert_equal band.to_s, Item.adjective_for_risk_text(percent)
			assert_equal Item::RISK_BAND_TEXT.fetch(band), Item.risk_text(percent)
		end
	end

	test "the charts are PNG images" do
		[Host.auth_coverage_graph, Host.other_os_graph, Host.windows_client_os_graph, Item.risks_by_severity_graph,
			Item.exploitability_graph, Item.findings_by_age_graph, Item.top_hosts_by_finding_count_graph].each do |png|
			assert_equal "\x89PNG".b, png.read(4)
		end
	end
end

class ChartTest < ActiveSupport::TestCase
	test "draws its series with the Gruff chart type" do
		drawn = []
		gruff = Class.new(Gruff::Bar) { define_method(:data) { |label, value| drawn << [label, value]; super(label, value) } }
		chart = Class.new(Risu::Graphs::Chart) { define_method(:gruff_class) { gruff } }

		png = chart.new(title: "T", series: { "A" => 1, "B" => 2 }, colors: Risu::GRAPH_COLORS, sort: false, marker_count: 1).to_png

		assert_equal [["A", 1], ["B", 2]], drawn
		assert_equal "\x89PNG".b, png.read(4)
	end

	test "Chart without a chart type cannot draw" do
		assert_raises(NotImplementedError) { Risu::Graphs::Chart.new(title: "T", series: [], colors: []).to_png }
	end

	test "the findings trend chart draws persistent and new counts" do
		graph = Risu::Graphs::FindingsTrendGraph.new(persistent: 3, new_findings: 2)

		assert_equal "\x89PNG".b, graph.to_png.read(4)
	end
end
