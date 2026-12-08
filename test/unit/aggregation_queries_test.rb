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

# The rollup and critical/high host and finding sets must give the same
# results as the original per-host, per-plugin loops, with a fixed number
# of queries and without loading whole findings.
class AggregationQueriesTest < ActiveSupport::TestCase
	include Risu::Models

	HOSTS = 30
	ROLLUPS = 5

	def setup
		setup_test_database(false)

		rollup_ids = (1..ROLLUPS).map do |n|
			Plugin.create!(:id => -99900 - n, :plugin_name => "Rollup #{n}", :family_name => "Risu Rollup Plugins").id
		end
		Plugin.create!(:id => 990601, :plugin_name => "Ordinary", :family_name => "General")

		HOSTS.times do |n|
			host = Host.create!(:name => "192.0.2.#{n + 1}", :ip => "192.0.2.#{n + 1}")
			# Every third host has a rollup finding, every fourth a critical, every
			# fifth a high; some have several.
			Item.create!(:host_id => host.id, :plugin_id => rollup_ids[n % ROLLUPS], :severity => 4, :port => 0, :plugin_output => "x" * 100) if n % 3 == 0
			Item.create!(:host_id => host.id, :plugin_id => rollup_ids[(n + 1) % ROLLUPS], :severity => 2, :port => 0) if n % 6 == 0
			(n % 3 + 1).times { Item.create!(:host_id => host.id, :plugin_id => 990601, :severity => 4, :port => 0) } if n % 4 == 0
			Item.create!(:host_id => host.id, :plugin_id => 990601, :severity => 3, :port => 0) if n % 5 == 0
			Item.create!(:host_id => host.id, :plugin_id => 990601, :severity => 1, :port => 0)
		end
		# A rollup finding left behind by a host that no longer exists
		Item.create!(:host_id => 999_999, :plugin_id => rollup_ids.first, :severity => 4, :port => 0)
	end

	def queries
		count = 0
		counter = ->(*, payload) { count += 1 unless payload[:name] == "SCHEMA" || payload[:sql] =~ /\A\s*(BEGIN|COMMIT|SAVEPOINT|RELEASE)/i }
		ActiveSupport::Notifications.subscribed(counter, "sql.active_record") { yield }
		count
	end

	def rollup_plugins
		Plugin.where(:family_name => "Risu Rollup Plugins").group(:id)
	end

	test "unique_hosts_with_common_missing_patches matches the per-host loop in one query" do
		expected = []
		Host.all.each do |host|
			rollup_plugins.each { |plugin| expected.push(host.id) if host.items.where(:plugin_id => plugin.id).count > 0 }
		end

		result = nil
		assert_operator queries { result = Host.unique_hosts_with_common_missing_patches }, :<=, 1
		assert_equal expected.uniq.sort, result
		assert_equal expected.uniq.size, Host.unique_hosts_with_common_missing_patches_count
	end

	test "common_patch_risks and critical_high_common_risks match the loops" do
		common = []
		rollup_plugins.each { |plugin| Item.where(:plugin_id => plugin.id).to_a.each { |item| common.push(item.id) } }
		expected = common + Item.critical_risks.to_a.map(&:id) + Item.high_risks.to_a.map(&:id)

		assert_equal common.sort, Item.common_patch_risks.sort
		assert_equal expected.sort, Item.critical_high_common_risks.sort
		assert_equal expected.size, Item.critical_high_common_risks_count
		assert_operator queries { Item.critical_high_common_risks }, :<=, 3
	end

	test "unique_hosts_with_critical_and_high matches the grouped loop without loading findings" do
		expected = []
		Item.critical_risks_by_host(Host.all.size).each { |item| expected.push(item.host_id) }
		Item.high_risks_by_host(Host.all.size).each { |item| expected.push(item.host_id) }

		loaded = []
		subscriber = ActiveSupport::Notifications.subscribe("instantiation.active_record") { |*, payload| loaded << payload[:class_name] }
		begin
			assert_equal expected.uniq, Host.unique_hosts_with_critical_and_high
		ensure
			ActiveSupport::Notifications.unsubscribe(subscriber)
		end
		assert_empty loaded, "no records are instantiated"
	end

	test "the combined host set is the union" do
		union = (Host.unique_hosts_with_common_missing_patches + Host.unique_hosts_with_critical_and_high).uniq

		assert_equal union, Host.uniquie_hosts_with_critical_high_common
		assert_equal union.size, Host.uniquie_hosts_with_critical_high_common_count
	end
end
