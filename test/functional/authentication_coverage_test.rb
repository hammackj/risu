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

# Authentication totals must count every host once, the same way in the
# chart, authentication_summary, host_inventory and ScanHelper.
class AuthenticationCoverageTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@authenticated = host("192.0.2.1", "true")
		@unauthenticated = host("192.0.2.2", "false")
		@missing = host("192.0.2.3")
	end

	def host(ip, *credentialed)
		host = Host.create!(:name => ip, :ip => ip, :start => Time.utc(2026, 11, 1))
		credentialed.each { |value| HostProperty.create!(:host_id => host.id, :name => "Credentialed_Scan", :value => value) }
		host
	end

	# Text written by a template's render.
	def rendered(template)
		document = Prawn::Document.new
		template.output = document
		template.page_count = 1
		lines = []
		template.define_singleton_method(:text) { |value, *| lines << value.to_s }
		document.define_singleton_method(:text) { |value, *| lines << value.to_s }
		template.render(document)
		lines
	end

	def value_after(lines, label)
		lines[lines.index(label) + 1]
	end

	test "hosts without the property count as unauthenticated and totals match Host.count" do
		counts = Host.authentication_counts

		assert_equal({ "auth" => 1, "unauth" => 2 }, counts)
		assert_equal Host.count, counts.values.sum
	end

	test "ScanHelper, the chart and authentication_summary agree" do
		helper = Object.new.extend(Risu::Templates::ScanHelper)
		assert_equal({ "auth" => 1, "unauth" => 2 }, helper.authenticated_count)

		assert_equal [["Authenticated (1)", 1], ["Unauthenticated (2)", 2]], Host.auth_coverage_graph_data
		assert_kind_of StringIO, Host.auth_coverage_graph

		lines = rendered(Risu::Templates::AuthenticationSummary.new)
		assert_equal "1", value_after(lines, "Authenticated Count:")
		assert_equal "2", value_after(lines, "UnAuthenticated Count:")
		assert_includes lines, "192.0.2.1"
	end

	test "host_inventory marks each host the same way the totals count it" do
		rows = Risu::Templates::HostInventory.new.inventory_rows.to_h { |row| [row[0], row[3]] }

		assert_equal({ "192.0.2.1" => "Y", "192.0.2.2" => "N", "192.0.2.3" => "-" }, rows)
	end

	test "a host with duplicate properties is counted once, as authenticated if any says true" do
		host("192.0.2.4", "false", "true")
		host("192.0.2.5", "true", "true")

		assert_equal({ "auth" => 3, "unauth" => 2 }, Host.authentication_counts)
		assert_equal true, Host.credentialed_scan_states[Host.find_by(:ip => "192.0.2.4").id]
	end

	test "properties of hosts that no longer exist are ignored" do
		HostProperty.create!(:host_id => 999_999, :name => "Credentialed_Scan", :value => "true")

		assert_equal({ "auth" => 1, "unauth" => 2 }, Host.authentication_counts)
		assert_equal [["Authenticated (1)", 1], ["Unauthenticated (2)", 2]], Host.auth_coverage_graph_data
	end

	test "values are compared without regard to case or surrounding space" do
		host("192.0.2.6", " TRUE ")

		assert_equal 2, Host.authentication_counts["auth"]
	end

	test "an empty category is left out of the chart" do
		HostProperty.where(:name => "Credentialed_Scan").update_all(:value => "true")
		HostProperty.create!(:host_id => @missing.id, :name => "Credentialed_Scan", :value => "true")

		assert_equal [["Authenticated (3)", 3]], Host.auth_coverage_graph_data
	end
end
