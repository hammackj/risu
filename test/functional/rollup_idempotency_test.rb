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

# Running rollup post processing more than once must not lose the original
# severity of rolled up findings or create additional rollup items.
class RollupIdempotencyTest < ActiveSupport::TestCase
	include Risu::Models

	ROLLUP_ID = -990001
	SOURCE_IDS = [990101, 990102]

	def setup
		setup_test_database(false)

		@host = Host.create!(:name => "192.0.2.40", :ip => "192.0.2.40")
		SOURCE_IDS.each { |id| Plugin.create!(:id => id, :plugin_name => "Synthetic #{id}", :risk_factor => "Critical") }

		@processor = Risu::Base::PostProcessBase.new
		@processor.info = {
			:description => "Synthetic rollup",
			:plugin_id => ROLLUP_ID,
			:plugin_name => "Synthetic Rollup",
			:item_name => "Update Synthetic",
			:plugin_ids => SOURCE_IDS
		}
	end

	def finding(plugin_id, severity, host = @host)
		Item.create!(:host_id => host.id, :plugin_id => plugin_id, :severity => severity, :rollup_finding => false)
	end

	def rollups(host = @host)
		Item.where(:host_id => host.id, :plugin_id => ROLLUP_ID, :rollup_finding => true)
	end

	def snapshot
		{
			:sources => Item.where(:plugin_id => SOURCE_IDS).order(:id).pluck(:severity, :real_severity),
			:rollups => Item.where(:plugin_id => ROLLUP_ID).order(:id).pluck(:host_id, :severity),
			:critical => Item.critical_risks.count,
			:total => Item.where(:severity => 0..4).count
		}
	end

	test "the first run hides the source finding and creates one rollup at its severity" do
		finding(SOURCE_IDS[0], 4)

		@processor.run

		assert_equal [[-1, 4]], Item.where(:plugin_id => SOURCE_IDS).pluck(:severity, :real_severity)
		assert_equal [4], rollups.pluck(:severity)
	end

	test "running the same processor twice changes nothing" do
		finding(SOURCE_IDS[0], 4)
		finding(SOURCE_IDS[1], 2)

		@processor.run
		first = snapshot

		@processor.run

		assert_equal first, snapshot
		assert_equal [[-1, 4], [-1, 2]], first[:sources]
		assert_equal [[@host.id, 4]], first[:rollups]
	end

	test "a finding added between runs updates the existing rollup" do
		finding(SOURCE_IDS[0], 2)
		@processor.run
		rollup_id = rollups.first.id

		finding(SOURCE_IDS[1], 4)
		@processor.run

		assert_equal [[rollup_id, 4]], rollups.pluck(:id, :severity)
		assert_equal [[-1, 2], [-1, 4]], Item.where(:plugin_id => SOURCE_IDS).order(:id).pluck(:severity, :real_severity)
	end

	test "duplicate rollups left by earlier versions are collapsed to one" do
		finding(SOURCE_IDS[0], 4)
		2.times { Item.create!(:host_id => @host.id, :plugin_id => ROLLUP_ID, :severity => 0, :rollup_finding => true) }

		@processor.run

		assert_equal [4], rollups.pluck(:severity)
	end

	test "each host gets its own rollup at its own severity" do
		other = Host.create!(:name => "192.0.2.41", :ip => "192.0.2.41")
		finding(SOURCE_IDS[0], 4)
		finding(SOURCE_IDS[1], 1, other)

		@processor.run
		@processor.run

		assert_equal [4], rollups.pluck(:severity)
		assert_equal [1], rollups(other).pluck(:severity)
	end

	test "findings imported before rollup_finding existed (NULL) are rolled up" do
		item = finding(SOURCE_IDS[0], 3)
		item.update_column(:rollup_finding, nil)

		@processor.run

		assert_equal [-1, 3], item.reload.then { |i| [i.severity, i.real_severity] }
		assert_equal [3], rollups.pluck(:severity)
	end

	test "the downgrade processor does not unhide a rolled up finding" do
		downgrade = Risu::Parsers::Nessus::PostProcess::DowngradePlugins.new
		plugin_id = 20007 # downgraded to medium by DowngradePlugins
		Plugin.create!(:id => plugin_id, :plugin_name => "SSL Version 2 and 3 Protocol Detection")
		@processor.info[:plugin_ids] = [plugin_id]

		item = finding(plugin_id, 3)

		@processor.run
		downgrade.run
		@processor.run

		item.reload
		assert_equal [-1, 2], [item.severity, item.real_severity]
		assert_equal [2], rollups.pluck(:severity)
	end

	test "the downgrade processor still downgrades findings that are not rolled up" do
		Plugin.create!(:id => 20007, :plugin_name => "SSL Version 2 and 3 Protocol Detection")
		item = finding(20007, 3)

		Risu::Parsers::Nessus::PostProcess::DowngradePlugins.new.run

		assert_equal 2, item.reload.severity
	end
end
