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

# Reports must keep representing findings after a rollup post processor has
# replaced them with a consolidated rollup item.
class RollupReportingTest < ActiveSupport::TestCase
	include Risu::Models

	ROLLUP_ID = -990002
	CRITICAL_ID = 990201
	MEDIUM_ID = 990202
	TODAY = Date.new(2026, 12, 1)

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@host = Host.create!(:name => "192.0.2.50", :ip => "192.0.2.50", :start => Time.utc(2026, 11, 1))
		@other = Host.create!(:name => "192.0.2.51", :ip => "192.0.2.51", :start => Time.utc(2026, 11, 1))

		Plugin.create!(:id => CRITICAL_ID, :plugin_name => "Synthetic Critical", :risk_factor => "Critical", :vuln_publication_date => TODAY - 2000)
		Plugin.create!(:id => MEDIUM_ID, :plugin_name => "Synthetic Medium", :risk_factor => "Medium", :vuln_publication_date => TODAY - 800)

		Item.create!(:host_id => @host.id, :plugin_id => CRITICAL_ID, :severity => 4, :rollup_finding => false)
		Item.create!(:host_id => @other.id, :plugin_id => CRITICAL_ID, :severity => 4, :rollup_finding => false)
		Item.create!(:host_id => @host.id, :plugin_id => MEDIUM_ID, :severity => 2, :rollup_finding => false)

		@processor = Risu::Base::PostProcessBase.new
		@processor.info = {
			:description => "Synthetic rollup",
			:plugin_id => ROLLUP_ID,
			:plugin_name => "Synthetic Rollup",
			:item_name => "Update Synthetic",
			:plugin_ids => [CRITICAL_ID, MEDIUM_ID]
		}

		@output_dir = Dir.mktmpdir('risu_rollup_reporting')
	end

	def teardown
		FileUtils.rm_rf(@output_dir)
	end

	def patch_age
		Risu::Templates::PatchAgePriority.new.age_findings(TODAY)
			.to_h { |f| [f[:plugin].id, [f[:days_old], f[:host_count]]] }
	end

	def inventory
		Risu::Templates::HostInventory.new.inventory_rows.to_h { |row| [row[0], row[4..7]] }
	end

	def render(name)
		manager = Risu::Base::TemplateManager.new "risu/templates"
		output_file = File.join(@output_dir, "#{name}.pdf")
		Risu::Base::Templater.new(name, Report, output_file, manager).generate
		output_file
	end

	test "with_original_severity matches findings before and after rollup but never rollup items" do
		before = Item.with_original_severity([3, 4]).pluck(:id).sort

		@processor.run

		assert_equal before, Item.with_original_severity([3, 4]).pluck(:id).sort
		assert_equal 2, before.size
	end

	test "patch age findings keep each original plugin, date and host count after rollup" do
		before = patch_age

		@processor.run

		assert_equal before, patch_age
		assert_equal({ CRITICAL_ID => [2000, 2], MEDIUM_ID => [800, 1] }, before)
	end

	test "patch age excludes medium findings younger than a year" do
		Plugin.find(MEDIUM_ID).update!(:vuln_publication_date => TODAY - 100)
		@processor.run

		assert_equal [CRITICAL_ID], patch_age.keys
	end

	test "host inventory counts critical hosts before and after rollup" do
		assert_equal({ "192.0.2.50" => ["1", "-", "1", "-"], "192.0.2.51" => ["1", "-", "-", "-"] }, inventory)

		@processor.run

		# Each host now has one critical rollup replacing its original findings
		assert_equal({ "192.0.2.50" => ["1", "-", "-", "-"], "192.0.2.51" => ["1", "-", "-", "-"] }, inventory)
	end

	test "host inventory totals match the Item severity totals after rollup" do
		@processor.run

		critical_total = inventory.values.sum { |c, _| c.to_i }

		assert_equal Item.critical_risks.count, critical_total
	end

	test "patch_age_priority and host_inventory render after rollup" do
		@processor.run

		%w[patch_age_priority host_inventory].each do |name|
			assert File.size(render(name)) > 0, "#{name} did not render"
		end
	end
end
