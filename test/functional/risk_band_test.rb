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

# The patch management rating and its narrative must come from one
# continuous set of bands, so fractional percentages are rated correctly.
class RiskBandTest < ActiveSupport::TestCase
	include Risu::Models

	{
		0 => :excellent, 5.5556 => :excellent, 5.995 => :excellent, 5.9999 => :excellent,
		6 => :great, 6.0 => :great, 10.5 => :great, 10.999 => :great,
		11 => :good, 15.5 => :good, 15.999 => :good,
		16 => :fair, 19.99 => :fair, 20 => :fair, 20.0 => :fair,
		20.0001 => :poor, 20.5 => :poor, 100 => :poor
	}.each do |percent, band|
		test "#{percent}% is #{band}" do
			assert_equal band, Item.risk_band(percent)
			assert_equal band.to_s, Item.adjective_for_risk_text(percent)
			assert_equal Item::RISK_BAND_TEXT.fetch(band), Item.risk_text(percent)
		end
	end

	test "every band has its own narrative" do
		assert_equal [:excellent, :great, :good, :fair, :poor], Item::RISK_BAND_TEXT.keys
		assert_equal 5, Item::RISK_BAND_TEXT.values.uniq.size
	end

	test "a fractional percentage gives a consistent rating and narrative in the graphs text" do
		setup_test_database(false)
		Report.title = "Example"

		hosts = 18.times.map { |i| Host.create!(:name => "192.0.2.#{i + 1}", :ip => "192.0.2.#{i + 1}") }
		Plugin.create!(:id => 990801, :plugin_name => "Synthetic Critical", :risk_factor => "Critical")
		Item.create!(:host_id => hosts.first.id, :plugin_id => 990801, :severity => 4, :port => 0)

		assert_in_delta 5.5556, Item.calculate_vulnerable_host_percent, 0.001

		text = Item.risks_by_severity_graph_text
		assert_includes text, "has a excellent handle on the patch management"
		assert_includes text, Item::RISK_BAND_TEXT[:excellent]
		assert_no_match(/critical patch management problem/, text)
	end

	test "with no hosts the percentage is zero rather than NaN" do
		setup_test_database(false)
		Report.title = "Example"

		assert_equal 0.0, Item.calculate_vulnerable_host_percent
		assert_includes Item.risks_by_severity_graph_text, "0% of the total assessed computers"
	end
end
