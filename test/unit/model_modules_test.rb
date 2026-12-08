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

# Host and Item methods live in modules by responsibility. They must still be
# called on the model, keep the scope of the relation they are called on, and
# keep the model's constants.
class ModelModulesTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)

		@a = Host.create!(:name => "192.0.2.10", :ip => "192.0.2.10", :os => "Microsoft Windows Server 2019 Standard")
		@b = Host.create!(:name => "192.0.2.2", :ip => "192.0.2.2", :os => "Microsoft Windows Server 2019 Standard")
		@c = Host.create!(:name => "192.0.2.3", :ip => "192.0.2.3", :os => "Linux Kernel 5.4")

		[@a, @b].each { |host| Item.create!(:host_id => host.id, :plugin_id => 990701, :severity => 4, :port => 0) }
		Item.create!(:host_id => @c.id, :plugin_id => 990702, :severity => 3, :port => 0)
	end

	test "OS scopes keep the relation they are chained on" do
		assert_equal [@a.id, @b.id].sort, Host.os_windows_2k19.pluck(:id).sort
		assert_equal [@b.id], Host.where(:ip => "192.0.2.2").os_windows_2k19.pluck(:id)
		assert_equal [@b.id], Host.where(:ip => "192.0.2.2").os_windows.os_windows_2k19.pluck(:id)
		assert_empty Host.where(:id => @c.id).os_windows
	end

	test "finding scopes keep the relation they are chained on" do
		assert_equal 2, Item.critical_risks.count
		assert_equal 1, Item.where(:host_id => @a.id).critical_risks.count
		assert_equal 1, Item.where(:host_id => @c.id).high_risks.count
	end

	test "ordering, statistics and constants are reached through the model" do
		assert_equal ["192.0.2.2", "192.0.2.3", "192.0.2.10"], Host.sorted.map(&:ip)
		assert_equal [@a.id, @b.id, @c.id].sort, Host.unique_hosts_with_critical_and_high.sort
		assert_equal 70, Host::OS_CONFIDENCE_THRESHOLD
		assert_equal "Critical", Item::SEVERITY_NAMES[4]
		assert_kind_of Hash, Host.windows_server_os_counts
		assert Host.respond_to?(:auth_coverage_graph_data)
		assert @a.respond_to?(:os_confident?)
	end

	test "charts, narratives and tables are reached through the model" do
		assert_equal "\x89PNG".b, Host.windows_os_graph.read(4)
		assert_match(/Windows/, Host.windows_os_graph_text)
		assert_equal :excellent, Item.risk_band(0)
		assert_equal "excellent", Item.adjective_for_risk_text(0)
		assert_kind_of String, Item::RISK_BAND_TEXT[:poor]
		assert_equal "Synthetic", Item.scrub_plugin_name("Synthetic (Remote)")
		assert_equal "\x89PNG".b, Item.risks_by_severity_graph.read(4)
	end
end
