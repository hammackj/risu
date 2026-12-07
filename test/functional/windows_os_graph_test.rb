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

# Each Windows host must be counted once in the Windows OS chart, and the
# narrative must describe the same buckets.
class WindowsOsGraphTest < ActiveSupport::TestCase
	include Risu::Models

	# Records the series passed to Gruff pie charts while a block runs.
	module RecordPieData
		def data(name, value, *rest)
			(Thread.current[:risu_pie_data] ||= []) << [name, value] if Thread.current[:risu_pie_data]
			super
		end
	end
	Gruff::Pie.prepend(RecordPieData)

	def setup
		setup_test_database(false)
		Report.title = "Test"
	end

	def hosts(*os_names)
		os_names.each_with_index do |os, i|
			Host.create!(:name => "192.0.2.#{i + 1}", :ip => "192.0.2.#{i + 1}", :os => os)
		end
	end

	def chart_series
		Thread.current[:risu_pie_data] = []
		Host.windows_os_graph
		Thread.current[:risu_pie_data]
	ensure
		Thread.current[:risu_pie_data] = nil
	end

	test "Server 2012 and Server 2019 are one host each, with no Other Windows" do
		hosts("Microsoft Windows Server 2012 R2 Standard", "Microsoft Windows Server 2019 Standard")

		assert_equal [["Server 2012", 1], ["Server 2019", 1]], chart_series

		text = Host.windows_os_graph_text
		assert_includes text, "50% (1) of the network is Windows Server 2012."
		assert_includes text, "50% (1) of the network is Windows Server 2019."
		assert_no_match(/another version/, text)
	end

	test "a Server 2019 only network is one bucket of one" do
		hosts("Microsoft Windows Server 2019 Datacenter")

		assert_equal [["Server 2019", 1]], chart_series
		assert_includes Host.windows_os_graph_text, "100% (1) of the network is Windows Server 2019."
		assert_equal true, Host.windows_os_graph_has_data?
	end

	test "an unknown Windows version is Other Windows in the chart and the narrative" do
		hosts("Microsoft Windows Server 2022 Standard", "Microsoft Windows Server 2008 R2")

		assert_equal [["Server 2008", 1], ["Other Windows", 1]], chart_series

		text = Host.windows_os_graph_text
		assert_includes text, "50% (1) of the network is Windows Server 2008."
		assert_includes text, "50% (1) of the network is another version of Windows."
	end

	test "Windows client versions are not in the server chart" do
		hosts("Microsoft Windows 10 Enterprise", "Microsoft Windows 11 Pro", "Microsoft Windows XP")

		assert_equal({}, Host.windows_server_os_counts)
		assert_equal [], chart_series
		assert_equal false, Host.windows_os_graph_has_data?
	end

	test "the chart and the narrative add up to the number of server hosts" do
		hosts("Microsoft Windows NT 4.0", "Microsoft Windows 2000 Server", "Microsoft Windows Server 2003",
			"Microsoft Windows Server 2019 Standard", "Microsoft Windows Server 2016", "Microsoft Windows 10 Pro", "Linux Kernel 5.15")

		series = chart_series
		assert_equal 5, series.sum { |_label, count| count }
		assert_equal series, Host.windows_server_os_counts.to_a

		text = Host.windows_os_graph_text
		assert_equal 5, text.scan(/^\d+% \((\d+)\)/).flatten.sum(&:to_i)
	end
end
