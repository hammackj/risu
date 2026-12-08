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
require 'tmpdir'

# UnmitigatedFindingsReader groups and ranks the risu_db_diff CSV rows.
class UnmitigatedFindingsReaderTest < ActiveSupport::TestCase
	Reader = Risu::Base::Engagement::UnmitigatedFindingsReader

	def setup
		@tmpdir = Dir.mktmpdir
	end

	def teardown
		FileUtils.rm_rf(@tmpdir)
	end

	def csv(rows)
		path = File.join(@tmpdir, "shared_items_global.csv")
		File.write(path, "host,mac,plugin_name,severity,unpatch_since\n" + rows.map { |row| row.join(",") + "\n" }.join)
		path
	end

	test "findings are grouped by name, ranked by severity then host count" do
		path = csv([
			["192.0.2.1", "AA:BB:CC:DD:EE:01", "Medium Finding", 2, 2024],
			["192.0.2.2", "AA:BB:CC:DD:EE:02", "Medium Finding", 2, 2024],
			["192.0.2.3", "AA:BB:CC:DD:EE:03", "High Finding", 3, 2023],
			["192.0.2.1", "AA:BB:CC:DD:EE:01", "Critical Finding", 4, 2024],
			["192.0.2.1", "AA:BB:CC:DD:EE:01", "Medium Finding", 2, 2024],
			["192.0.2.4", "AA:BB:CC:DD:EE:04", "Other Medium", 2, nil]
		])

		findings = Reader.new(path: path, min_severity: 2).call

		assert_equal ["Critical Finding", "High Finding", "Medium Finding", "Other Medium"], findings.map { |f| f[:finding] }
		medium = findings[2]
		assert_equal({ finding: "Medium Finding", severity: "Medium", host_count: 2, hosts: ["192.0.2.1", "192.0.2.2"], since: "2024", sort_sev: 2 }, medium)
		assert_equal "unknown", findings[3][:since]
	end

	test "findings below the minimum severity are left out, 3 by default" do
		path = csv([
			["192.0.2.1", "AA:BB:CC:DD:EE:01", "High Finding", 3, 2023],
			["192.0.2.1", "AA:BB:CC:DD:EE:01", "Medium Finding", 2, 2023],
			["192.0.2.1", "AA:BB:CC:DD:EE:01", "Low Finding", 1, 2023]
		])

		assert_equal ["High Finding"], Reader.new(path: path).call.map { |f| f[:finding] }
		assert_equal ["High Finding", "Medium Finding"], Reader.new(path: path, min_severity: "2").call.map { |f| f[:finding] }
	end

	test "the result is limited to the first findings" do
		path = csv((1..12).map { |n| ["192.0.2.#{n}", "AA:BB:CC:DD:EE:01", "Finding #{n}", 3, 2023] })

		assert_equal 10, Reader.new(path: path).call.size
		assert_equal 3, Reader.new(path: path).call(limit: 3).size
	end

	test "a missing or unset file reads as no findings" do
		assert_equal [], Reader.new(path: nil).call
		assert_equal [], Reader.new(path: File.join(@tmpdir, "missing.csv")).call
	end

	test "severity labels" do
		assert_equal ["Info", "Low", "Medium", "High", "Critical", "Info"], [0, 1, 2, 3, 4, 9].map { |s| Reader.severity_label(s) }
	end
end
