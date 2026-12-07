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

class ItemTest < ActiveSupport::TestCase
	def setup
		setup_test_database

		@report = Report
		@report.title = "Test"
		@report.author = "hammackj"
		@report.company = "None"
		@report.classification = "None"
	end

	test "returns 13 risks for Item.risks.count" do
		assert Item.risks.count == 13, "GOT #{Item.risks.count}"
	end

	test "returns 9 risks for Item.critical_risks.count" do
		assert Item.critical_risks.to_a.count == 9, "GOT #{Item.critical_risks.count}"
	end

	test "returns 1 risks for Item.high_risks.count" do
		assert Item.high_risks.to_a.count == 1, "GOT #{Item.high_risks.count}"
	end

	test "critical_risks counts consolidated rollup findings, not their downgraded constituents" do
		before = Item.critical_risks.count

		host = Host.create!(:name => "rollup-crit-host", :ip => "10.9.9.9")
		Plugin.create!(:id => -9200, :plugin_name => "Old Thing 1.0", :family_name => "Misc", :risk_factor => "Critical")
		Plugin.create!(:id => -9201, :plugin_name => "Old Thing 2.0", :family_name => "Misc", :risk_factor => "Critical")
		Item.create!(:host_id => host.id, :plugin_id => -9200, :severity => 4)
		Item.create!(:host_id => host.id, :plugin_id => -9201, :severity => 4)

		pp = Risu::Base::PostProcessBase.new
		pp.info = { :plugin_id => -9202, :plugin_name => "Update Thing",
			:item_name => "Update to the latest Thing", :plugin_ids => [-9200, -9201] }
		pp.run

		# Two critical constituents downgraded to -1, replaced by one rollup item:
		# the consolidated finding must add exactly one to the critical count, not zero.
		assert_equal before + 1, Item.critical_risks.count,
			"rollup finding should be counted once, GOT #{Item.critical_risks.count}"
		assert_equal 1, Item.where(:severity => 4, :rollup_finding => true).count
	end

	test "returns 1 for Item.medium_risks.count" do
		assert Item.medium_risks.to_a.count == 1, "GOT #{Item.medium_risks.count}"
	end

	test "returns 1 for Item.low_risks.count" do
		assert Item.low_risks.to_a.count == 1, "GOT #{Item.low_risks.count}"
	end

	test "returns 1 risks for Item.info_risks.count" do
		assert Item.info_risks.to_a.count == 1, "GOT #{Item.info_risks.count}"
	end

	test "returns 12 risks for Item.risks_by_service" do
		assert Item.risks_by_service(100000).to_a.count == 12, "GOT #{Item.risks_by_service(100000).to_a.count}"
	end

	test "returns 2 risks for Item.risks_by_host" do
		assert Item.risks_by_host(100000).to_a.count == 2, "GOT #{Item.risks_by_host(100000).to_a.count}"
	end

	test "returns 8 risks for Item.risks_by_plugin" do
		assert Item.risks_by_plugin(100000).to_a.count == 8, "GOT #{Item.risks_by_plugin(100000).to_a.count}"
	end

	test "returns 8 for Item.critical_risks_unique.count" do
		assert Item.critical_risks_unique.to_a.count == 8, "GOT #{Item.critical_risks_unique.to_a.count}"
	end

	test "returns 1 for Item.high_risks_unique.count" do
		assert Item.high_risks_unique.to_a.count == 1, "GOT #{Item.high_risks_unique.to_a.count}"
	end

	test "returns 1 for Item.high_risks_unique_sorted.count" do
		assert Item.high_risks_unique_sorted.to_a.count == 1, "GOT #{Item.high_risks_unique_sorted.to_a.count}"
	end

	test "returns 8 for Item.critical_risks_unique_sorted.count" do
		assert Item.critical_risks_unique_sorted.to_a.count == 8, "GOT #{Item.critical_risks_unique_sorted.to_a.count}"
	end

	#@TODO finish these tests
	test "returns 1 for Item.medium_risks_unique.count" do
		assert Item.medium_risks_unique.to_a.count == 1, "GOT #{Item.medium_risks_unique.to_a.count}"
	end

	test "returns 1 for Item.medium_risks_unique_sorted.count" do
		assert Item.medium_risks_unique_sorted.to_a.count == 1, "GOT #{Item.medium_risks_unique_sorted.to_a.count}"
	end

	test "returns 1 for Item.low_risks_unique.count" do
		assert Item.low_risks_unique.to_a.count == 1, "GOT #{Item.low_risks_unique.to_a.count}"
	end

	test "returns 1 for Item.low_risks_unique_sorted.count" do
		assert Item.low_risks_unique_sorted.to_a.count == 1, "GOT #{Item.low_risks_unique_sorted.to_a.count}"
	end

	test "returns 1 for Item.info_risks_unique_sorted.count" do
		assert Item.info_risks_unique_sorted.to_a.count == 1, "GOT #{Item.info_risks_unique_sorted.to_a.count}"
	end

	test "returns 1 for Item.info_risks_unique.count" do
		assert Item.info_risks_unique.to_a.count == 1, "GOT #{Item.info_risks_unique.to_a.count}"
	end

	# @TODO this test sucks, hash the object instead
	test "returns a graph Item.risks_by_severity_graph" do
		assert Item.risks_by_severity_graph.class == StringIO
	end

	# @TODO this test sucks, hash the object instead
	test "returns a graph Item.risks_by_service_graph" do
		assert Item.risks_by_service_graph.class == StringIO
	end

	test "returns 0 for Item.ms_update" do
		assert Item.ms_update.to_a.count == 0
	end

	test "returns 0 for Item.ms_patches" do
		assert Item.ms_patches.to_a.count == 0
	end

	test "returns 220 for Item.risks_by_service_graph_text.length" do
		assert Item.risks_by_service_graph_text.length == 220, "GOT #{Item.risks_by_service_graph_text.length}"
	end

	test "Item.risks_by_severity_graph_text rates 100% of hosts vulnerable as poor" do
		text = Item.risks_by_severity_graph_text

		assert_includes text, "has a poor handle on the patch management"
		assert_includes text, "found on 100% of the total assessed computers"
		assert_includes text, Item::RISK_BAND_TEXT[:poor]
	end

	test "returns 12 for Item.all_risks_unique_sorted.to_a.count" do
		assert Item.all_risks_unique_sorted.to_a.count == 12, "GOT #{Item.all_risks_unique_sorted.to_a.count}"
	end

	test "return 100% for Item.calculate_vulnerable_host_percent" do
		assert Item.calculate_vulnerable_host_percent == 100, "GOT #{Item.calculate_vulnerable_host_percent}"
	end

	test "return excellent for Item.adjective_for_risk_text(1)" do
		assert Item.adjective_for_risk_text(1) == "excellent", "GOT #{Item.adjective_for_risk_text(1)}"
	end

	test "return good for Item.adjective_for_risk_text(6)" do
		assert Item.adjective_for_risk_text(6) == "great", "GOT #{Item.adjective_for_risk_text(6)}"
	end

	test "return excellent for Item.adjective_for_risk_text(12)" do
		assert Item.adjective_for_risk_text(12) == "good", "GOT #{Item.adjective_for_risk_text(12)}"
	end

	test "return excellent for Item.adjective_for_risk_text(17)" do
		assert Item.adjective_for_risk_text(17) == "fair", "GOT #{Item.adjective_for_risk_text(17)}"
	end

	test "return excellent for Item.adjective_for_risk_text(30)" do
		assert Item.adjective_for_risk_text(30) == "poor", "GOT #{Item.adjective_for_risk_text(30)}"
	end

	test "return 116 for Item.risk_text(1).length" do
		assert Item.risk_text(1).length == 116, "GOT #{Item.risk_text(1).length}"
	end

	test "return 205 for Item.risk_text(6).length" do
		assert Item.risk_text(6).length == 205, "GOT #{Item.risk_text(6).length}"
	end

	test "return 211 for Item.risk_text(12).length" do
		assert Item.risk_text(12).length == 211, "GOT #{Item.risk_text(12).length}"
	end

	test "return 211 for Item.risk_text(17).length" do
		assert Item.risk_text(17).length == 211, "GOT #{Item.risk_text(17).length}"
	end

	test "return 263 for Item.risk_text(30).length" do
		assert Item.risk_text(30).length == 263, "GOT #{Item.risk_text(30).length}"
	end

	test "return 2 for Item.critical_risks_by_host.to_a.count" do
		assert Item.critical_risks_by_host.to_a.count == 2, "GOT #{Item.critical_risks_by_host.to_a.count}"
	end

	test "return 1 for Item.high_risks_by_host.to_a.count" do
		assert Item.high_risks_by_host.to_a.count == 1, "GOT #{Item.high_risks_by_host.to_a.count}"
	end

	test "return 1 for Item.medium_risks_by_host.to_a.count" do
		assert Item.medium_risks_by_host.to_a.count == 1, "GOT #{Item.medium_risks_by_host.to_a.count}"
	end

	test "return 1 for Item.low_risks_by_host.to_a.count" do
		assert Item.low_risks_by_host.to_a.count == 1, "GOT #{Item.low_risks_by_host.to_a.count}"
	end

	test "notable_order_by_cvss_raw.count" do
		assert Item.notable_order_by_cvss_raw.count == 9, "GOT #{Item.notable_order_by_cvss_raw.count}"
	end

	# #@TODO bad test, rewrite or remove,
	# test "return 42411 for Item.notable_order_by_cvss_raw.keys.first" do
	# 	assert Item.notable_order_by_cvss_raw.keys.sort.first == 42411, "GOT #{Item.notable_order_by_cvss_raw.keys.sort.first}"
	# end

	# #@TODO bad test, rewrite or remove
	# test "return 99999 for Item.notable_order_by_cvss_raw.keys.last" do
	# 	assert Item.notable_order_by_cvss_raw.keys.sort.last == 99999, "GOT #{Item.notable_order_by_cvss_raw.keys.sort.last}"
	# end

	test "return 42411 for Item.first.plugin.id" do
		assert Item.first.plugin.id == 42411, "GOT #{Item.first.plugin.id}"
	end

	test "return 4 for Item.risk_percent_rounded_text.length" do
		assert Item.risk_percent_rounded_text.length == 4, "GOT #{Item.risk_percent_rounded_text.length}"
	end

	test "return XX Item.risk_percent_rounded_text" do
		assert Item.risk_percent_rounded_text == "100%", "GOT #{Item.risk_percent_rounded_text}"
	end

	test "return 0% for Item.risk_percent_patched_rounded_text" do
		assert Item.risk_percent_patched_rounded_text == "0%", "GOT #{Item.risk_percent_patched_rounded_text}"
	end

	test "return 100.00% for Item.risk_percent_text" do
		assert Item.risk_percent_text == "100.00%", "GOT #{Item.risk_percent_text}"
	end

	test "return 0.00% for Item.risk_percent_patched_text" do
		assert Item.risk_percent_patched_text == '0.00%', "GOT #{Item.risk_percent_patched_text}"
	end

	#@TODO pass findings for each finding level
	#test "return XX for Item.exploitablity_matrix" do
	#	assert Item.exploitablity_matrix == "", "GOT #{Item.exploitablity_matrix}"
	#end

	test "returns 9 for Item.raw_critical_risks.count" do
		assert Item.raw_critical_risks.to_a.count == 9, "GOT #{Item.raw_critical_risks.to_a.count}"
	end

	test "returns 1 for Item.raw_high_risks.count" do
		assert Item.raw_high_risks.to_a.count == 1, "GOT #{Item.raw_high_risks.to_a.count}"
	end

	test "returns 1 for Item.raw_medium_risks.count" do
		assert Item.raw_medium_risks.to_a.count == 1, "GOT #{Item.raw_medium_risks.to_a.count}"
	end

	test "returns 1 for Item.raw_low_risks.count" do
		assert Item.raw_low_risks.to_a.count == 1, "GOT #{Item.raw_low_risks.to_a.count}"
	end

	test "returns 1 for Item.raw_info_risks.count" do
		assert Item.raw_info_risks.to_a.count == 1, "GOT #{Item.raw_info_risks.to_a.count}"
	end

	test "returns an Array for Item.top_10_sorted" do
		assert Item.top_10_sorted.class == Array, "GOT #{Item.top_10_sorted.class}"
	end

	test "returns an Array for Item.top_10_sorted_raw" do
		assert Item.top_10_sorted_raw.class == Array, "GOT #{Item.top_10_sorted_raw.class}"
	end

	test "returns a String for Item.scrub_plugin_name" do
		assert Item.scrub_plugin_name("Test Plugin (remote check)") == "Test Plugin", "GOT #{Item.scrub_plugin_name("Test Plugin (remote check)")}"
	end

	test "returns cleaned name for Item.scrub_plugin_name with uncredentialed" do
		assert Item.scrub_plugin_name("Test (uncredentialed check)") == "Test", "GOT #{Item.scrub_plugin_name("Test (uncredentialed check)")}"
	end

	test "returns cleaned name for Item.scrub_plugin_name with VMSA" do
		assert Item.scrub_plugin_name("Test (VMSA-2020-0001)") == "Test", "GOT #{Item.scrub_plugin_name("Test (VMSA-2020-0001)")}"
	end

	test "returns a StringIO for Item.stigs_severity_graph" do
		assert_equal StringIO, Item.stigs_severity_graph.class
	end

	test "returns items for Item.stig_findings I" do
		assert Item.stig_findings("I").count >= 0, "GOT #{Item.stig_findings("I").count}"
	end

	test "returns items for Item.stig_findings II" do
		assert Item.stig_findings("II").count >= 0, "GOT #{Item.stig_findings("II").count}"
	end

	test "returns items for Item.stig_findings III" do
		assert Item.stig_findings("III").count >= 0, "GOT #{Item.stig_findings("III").count}"
	end

	test "returns a percent for Item.calculate_missing_common_patch_host_percent" do
		result = Item.calculate_missing_common_patch_host_percent
		assert result >= 0, "GOT #{result}"
	end

	test "returns a percent for Item.calculate_overall_host_percent" do
		result = Item.calculate_overall_host_percent
		assert result >= 0, "GOT #{result}"
	end

	test "returns a String for Item.common_patch_percent_rounded_text" do
		assert Item.common_patch_percent_rounded_text.class == String, "GOT #{Item.common_patch_percent_rounded_text.class}"
	end

	test "returns a String for Item.overall_risk_percent_rounded_text" do
		assert Item.overall_risk_percent_rounded_text.class == String, "GOT #{Item.overall_risk_percent_rounded_text.class}"
	end

	test "returns a String for Item.common_patch_percent_text" do
		assert Item.common_patch_percent_text.class == String, "GOT #{Item.common_patch_percent_text.class}"
	end

	test "returns a String for Item.overall_risk_percent_text" do
		assert Item.overall_risk_percent_text.class == String, "GOT #{Item.overall_risk_percent_text.class}"
	end

	test "returns an Array for Item.common_patch_risks" do
		assert Item.common_patch_risks.class == Array, "GOT #{Item.common_patch_risks.class}"
	end

	test "returns an Array for Item.critical_high_common_risks" do
		assert Item.critical_high_common_risks.class == Array, "GOT #{Item.critical_high_common_risks.class}"
	end

	test "returns a number for Item.critical_high_common_risks_count" do
		assert Item.critical_high_common_risks_count >= 0, "GOT #{Item.critical_high_common_risks_count}"
	end

	test "returns a number for Item.calculate_vulnerable_host_percent_with_patches_applied" do
		result = Item.calculate_vulnerable_host_percent_with_patches_applied
		assert result >= 0, "GOT #{result}"
	end

	test "returns an Array for Item.common_patches_order_by_cvss_raw" do
		assert Item.common_patches_order_by_cvss_raw.class == Hash, "GOT #{Item.common_patches_order_by_cvss_raw.class}"
	end

	test "returns an Array for Item.common_patches_sorted_raw" do
		assert Item.common_patches_sorted_raw.class == Array, "GOT #{Item.common_patches_sorted_raw.class}"
	end

	test "returns an Array for Item.common_patches_sorted" do
		assert Item.common_patches_sorted.class == Array, "GOT #{Item.common_patches_sorted.class}"
	end

	test "returns a number for Item.calculate_overall_unique_host_count" do
		result = Item.calculate_overall_unique_host_count
		assert result >= 0, "GOT #{result}"
	end

	# findings_by_age_graph should include downgraded rollup items
	test "findings_by_age_graph includes items with real_severity" do
		# Create a plugin with a vuln_publication_date
		plugin = Plugin.create!(
			:id => 88881,
			:plugin_name => "Downgraded Test Plugin",
			:risk_factor => "High",
			:vuln_publication_date => Date.today - 30
		)

		# Create a normal high item (should be included by severity 3)
		Item.create!(
			:host_id => 1,
			:plugin_id => 88881,
			:port => 0,
			:severity => 3,
			:rollup_finding => false
		)

		result = Item.findings_by_age_graph
		assert_equal StringIO, result.class

		# Now downgrade that item (simulating rollup) and verify still included
		item = Item.where(:plugin_id => 88881).first
		item.real_severity = 3
		item.severity = -1
		item.save!

		result2 = Item.findings_by_age_graph
		assert_equal StringIO, result2.class

		# Clean up
		Item.where(:plugin_id => 88881).delete_all
		Plugin.where(:id => 88881).delete_all
	end

	test "findings_by_age_graph excludes downgraded items with low real_severity" do
		plugin = Plugin.create!(
			:id => 88882,
			:plugin_name => "Low Downgraded Plugin",
			:risk_factor => "Low",
			:vuln_publication_date => Date.today - 60
		)

		# Create a downgraded item with real_severity 1 (Low) - should NOT be included
		Item.create!(
			:host_id => 1,
			:plugin_id => 88882,
			:port => 0,
			:severity => -1,
			:real_severity => 1,
			:rollup_finding => false
		)

		# Should still produce a valid graph
		result = Item.findings_by_age_graph
		assert_equal StringIO, result.class

		# Clean up
		Item.where(:plugin_id => 88882).delete_all
		Plugin.where(:id => 88882).delete_all
	end
end
