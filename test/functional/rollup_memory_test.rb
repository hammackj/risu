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

# Rollup processing must not load findings (and their potentially large
# plugin output) into memory, and must give the same result however the
# findings are distributed.
class RollupMemoryTest < ActiveSupport::TestCase
	include Risu::Models

	ROLLUP_ID = -990003
	PLUGIN_IDS = [990501, 990502].freeze
	EVIDENCE = "x" * 50_000

	def setup
		setup_test_database(false)

		@hosts = (1..3).map { |n| Host.create!(:name => "192.0.2.#{n}", :ip => "192.0.2.#{n}") }
		PLUGIN_IDS.each { |id| Plugin.create!(:id => id, :plugin_name => "Synthetic #{id}", :risk_factor => "High") }

		@processor = Risu::Base::PostProcessBase.new
		@processor.info = {
			:description => "Synthetic rollup",
			:plugin_id => ROLLUP_ID,
			:plugin_name => "Synthetic Rollup",
			:item_name => "Update Synthetic",
			:plugin_ids => PLUGIN_IDS
		}
	end

	def finding(host, plugin_id, severity)
		Item.create!(:host_id => host.id, :plugin_id => plugin_id, :port => 0, :severity => severity,
			:plugin_output => EVIDENCE, :rollup_finding => false)
	end

	# Item records instantiated and SQL run during the block.
	def instrument
		instantiated = 0
		statements = []

		on_instantiate = ->(*, payload) { instantiated += payload[:record_count] if payload[:class_name] == "Risu::Models::Item" }
		on_sql = ->(*, payload) { statements << payload[:sql] }

		ActiveSupport::Notifications.subscribed(on_instantiate, "instantiation.active_record") do
			ActiveSupport::Notifications.subscribed(on_sql, "sql.active_record") { yield }
		end

		[instantiated, statements]
	end

	def rollup_severities
		Item.where(:plugin_id => ROLLUP_ID, :rollup_finding => true).pluck(:host_id, :severity).sort
	end

	test "findings are not loaded into memory" do
		@hosts.each { |host| 50.times { |i| finding(host, PLUGIN_IDS[i % 2], 1 + i % 4) } }

		instantiated, statements = instrument { @processor.run }

		assert_operator instantiated, :<=, @hosts.size, "only rollup items may be loaded, one per host"
		assert statements.none? { |sql| sql =~ /plugin_output/i }, "no statement may read plugin output"
		assert_equal 150, Item.where(:plugin_id => PLUGIN_IDS, :severity => -1).count
	end

	test "each host's rollup has the highest original severity of its own findings" do
		finding(@hosts[0], PLUGIN_IDS[0], 4)
		finding(@hosts[0], PLUGIN_IDS[1], 2)
		finding(@hosts[1], PLUGIN_IDS[0], 1)
		finding(@hosts[1], PLUGIN_IDS[1], 3)
		finding(@hosts[2], PLUGIN_IDS[1], 0)

		@processor.run
		expected = [[@hosts[0].id, 4], [@hosts[1].id, 3], [@hosts[2].id, 0]]
		assert_equal expected, rollup_severities

		@processor.run
		assert_equal expected, rollup_severities
		assert_equal 3, Item.where(:plugin_id => ROLLUP_ID).count
	end

	test "original severities are kept and findings stay hidden across runs" do
		finding(@hosts[0], PLUGIN_IDS[0], 4)
		finding(@hosts[0], PLUGIN_IDS[1], 2)

		2.times { @processor.run }

		assert_equal [[-1, 2], [-1, 4]], Item.where(:plugin_id => PLUGIN_IDS).pluck(:severity, :real_severity).sort
	end

	test "a finding added after a run is rolled up with the existing ones" do
		finding(@hosts[0], PLUGIN_IDS[0], 2)
		@processor.run

		finding(@hosts[0], PLUGIN_IDS[1], 4)
		@processor.run

		assert_equal [[@hosts[0].id, 4]], rollup_severities
		assert_equal [[-1, 2], [-1, 4]], Item.where(:plugin_id => PLUGIN_IDS).pluck(:severity, :real_severity).sort
	end
end
