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

class RiskScoreTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database
	end

	def find_risk_score_processor
		Risu::Base::PostProcessBase.possible_postprocesses.find { |klass|
			klass.name =~ /RiskScore/
		}
	end

	test "RiskScore postprocessor should exist" do
		assert find_risk_score_processor != nil, "RiskScore postprocessor not found"
	end

	test "RiskScore should have description" do
		instance = find_risk_score_processor.new
		assert_equal "RiskScore Calculator", instance.info[:description]
	end

	test "RiskScore should have plugin_id of 0" do
		instance = find_risk_score_processor.new
		assert_equal 0, instance.info[:plugin_id]
	end

	test "RiskScore run should not raise errors" do
		instance = find_risk_score_processor.new
		assert_nothing_raised { instance.run }
	end

	test "RiskScore should set item risk scores after run" do
		instance = find_risk_score_processor.new
		instance.run
		scored_items = Item.where.not(:risk_score => nil).where("risk_score > 0")
		assert scored_items.count > 0, "Expected some items to have risk scores > 0 after run"
	end

	test "RiskScore should set host risk scores after run" do
		instance = find_risk_score_processor.new
		instance.run
		scored_hosts = Host.where.not(:risk_score => nil).where("risk_score > 0")
		assert scored_hosts.count > 0, "Expected some hosts to have risk scores > 0 after run"
	end

	test "RiskScore should set plugin risk scores after run" do
		instance = find_risk_score_processor.new
		instance.run
		scored_plugins = Plugin.where.not(:risk_score => nil).where("risk_score > 0")
		assert scored_plugins.count > 0, "Expected some plugins to have risk scores > 0 after run"
	end

	test "RiskScore should give a higher score to an exploitable plugin with otherwise identical inputs" do
		today = Date.new(2026, 1, 1)

		exploitable = Plugin.find_by_id(99998)
		exploitable.update!(:vuln_publication_date => "2025-01-01", :cvss_base_score => 8.0, :exploit_available => true)

		other = Plugin.find_by_id(99997)
		other.update!(:vuln_publication_date => "2025-01-01", :cvss_base_score => 8.0, :exploit_available => false)

		find_risk_score_processor.new.calculate_item_risk_score(today)

		item_exploitable = Item.where(:plugin_id => 99998).first
		item_other = Item.where(:plugin_id => 99997).first

		assert_operator item_exploitable.risk_score, :>, item_other.risk_score
	end

	test "RiskScore.score follows the documented formula" do
		klass = find_risk_score_processor
		today = Date.new(2026, 1, 1)
		plugin = Plugin.new(:cvss_base_score => 10.0, :vuln_publication_date => Date.new(2025, 1, 1), :exploit_available => false)

		assert_in_delta 10.0 * 365 * 0.8, klass.score(plugin, today), 0.0001

		plugin.exploit_available = true
		assert_in_delta 10.0 * 365 * 0.8 * 1.5, klass.score(plugin, today), 0.0001
	end

	test "RiskScore.score uses one day for unknown or future publication dates and zero for missing CVSS" do
		klass = find_risk_score_processor
		today = Date.new(2026, 1, 1)

		assert_in_delta 5.0 * 0.8, klass.score(Plugin.new(:cvss_base_score => 5.0), today), 0.0001
		assert_in_delta 5.0 * 0.8, klass.score(Plugin.new(:cvss_base_score => 5.0, :vuln_publication_date => Date.new(2027, 1, 1)), today), 0.0001
		assert_equal 0.0, klass.score(Plugin.new(:vuln_publication_date => Date.new(2025, 1, 1)), today)
	end

	test "RiskScore plugin and host scores are the sums of their item scores" do
		find_risk_score_processor.new.run

		Plugin.all.each do |plugin|
			assert_equal Item.where(:plugin_id => plugin.id).sum(:risk_score), plugin.risk_score.to_i, "plugin #{plugin.id}"
		end

		Host.all.each do |host|
			assert_equal Item.original_findings.where(:host_id => host.id).sum(:risk_score), host.risk_score.to_i, "host #{host.id}"
		end
	end

	test "RiskScore run handles plugins without items" do
		Plugin.create!(:id => 990401, :plugin_name => "No findings")

		find_risk_score_processor.new.run

		assert_equal 0, Plugin.find(990401).risk_score
	end

	test "RiskScore host scores are the same before and after a rollup" do
		host = Host.create!(:name => "192.0.2.100")
		[990701, 990702].each_with_index do |id, i|
			Plugin.create!(:id => id, :plugin_name => "Synthetic #{id}", :cvss_base_score => 7.5 + i, :vuln_publication_date => Date.new(2024, 1, 1))
			Item.create!(:host_id => host.id, :plugin_id => id, :severity => 3, :rollup_finding => false)
		end

		scorer = find_risk_score_processor.new
		scorer.run
		before = host.reload.risk_score

		rollup = Risu::Base::PostProcessBase.new
		rollup.info = { :description => "Synthetic rollup", :plugin_id => -990700, :plugin_name => "Synthetic Rollup",
			:item_name => "Update Synthetic", :plugin_ids => [990701, 990702] }
		rollup.run
		scorer.run

		assert_operator before, :>, 0
		assert_equal before, host.reload.risk_score
		assert_operator Item.where(:host_id => host.id, :rollup_finding => true).first.risk_score, :>, 0
	end
end
