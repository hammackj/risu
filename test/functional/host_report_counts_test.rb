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

# Per-host report tables must be built with a fixed number of queries,
# however many hosts there are, and must give the same totals as counting
# each host individually.
class HostReportCountsTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)
		Plugin.create!(:id => 990301, :plugin_name => "Synthetic")
	end

	def add_hosts(count, offset = 0)
		count.times do |i|
			n = offset + i
			host = Host.create!(:name => "192.0.2.#{n}", :ip => "192.0.2.#{n}", :netbios => (n.even? ? "HOST#{n}" : nil))

			# A different mix of severities per host, including a rolled up (-1) item
			[4, 3, 3, 2, 1, 0, 0, -1].first(2 + (n % 7)).each do |severity|
				Item.create!(:host_id => host.id, :plugin_id => 990301, :severity => severity, :real_severity => (severity == -1 ? 4 : nil))
			end

			HostProperty.create!(:host_id => host.id, :name => "Credentialed_Scan", :value => (n % 3 == 0 ? "true" : "false")) unless n % 4 == 1
		end
	end

	def count_queries
		queries = 0
		counter = ->(*, payload) { queries += 1 unless payload[:name] == "SCHEMA" || payload[:cached] }

		ActiveSupport::Notifications.subscribed(counter, "sql.active_record") { yield }

		queries
	end

	# What each host's row should contain, counted one host at a time
	def expected_summary
		Host.sorted.map do |host|
			counts = [4, 3, 2, 1, 0].map { |s| Item.where(:host_id => host.id, :severity => s).count }
			name = host.netbios ? "#{host.name} (#{host.netbios})" : host.name
			[name, counts.sum] + counts
		end
	end

	def expected_inventory
		Host.sorted.map do |host|
			prop = host.host_properties.where(:name => "Credentialed_Scan").first
			auth = prop.nil? ? "-" : (prop.value == "true" ? "Y" : "N")
			counts = [4, 3, 2, 1].map { |s| Item.where(:host_id => host.id, :severity => s).count }

			[host.ip, host.fqdn || "-", host.os || "Unknown", auth] + counts.map { |c| c > 0 ? c.to_s : "-" }
		end
	end

	test "host summary rows match per-host counts" do
		add_hosts(9)

		assert_equal expected_summary, Risu::Templates::HostSummary.new.summary_rows
	end

	test "host inventory rows match per-host counts" do
		add_hosts(9)

		assert_equal expected_inventory, Risu::Templates::HostInventory.new.inventory_rows
	end

	test "host summary query count does not grow with the number of hosts" do
		add_hosts(2)
		small = count_queries { Risu::Templates::HostSummary.new.summary_rows }

		add_hosts(20, 2)
		large = count_queries { Risu::Templates::HostSummary.new.summary_rows }

		assert_equal small, large
	end

	test "host inventory query count does not grow with the number of hosts" do
		add_hosts(2)
		small = count_queries { Risu::Templates::HostInventory.new.inventory_rows }

		add_hosts(20, 2)
		large = count_queries { Risu::Templates::HostInventory.new.inventory_rows }

		assert_equal small, large
	end

	test "host property lookups by host and name use an index" do
		plan = ActiveRecord::Base.connection.select_rows(
			"EXPLAIN QUERY PLAN SELECT * FROM host_properties WHERE host_id = 1 AND name = 'Credentialed_Scan'"
		).flatten.join(" ")

		assert_match(/USING INDEX/i, plan)
	end

	test "ensure_indexes adds the host_properties index to an existing database" do
		connection = ActiveRecord::Base.connection
		connection.remove_index(:host_properties, [:host_id, :name])

		Risu::Base::Schema.ensure_indexes(connection)

		assert connection.index_exists?(:host_properties, [:host_id, :name])
	end
end
