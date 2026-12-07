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

# How engagement config YAML is loaded: which types are accepted.
class EngagementConfigLoadingTest < ActiveSupport::TestCase

	def setup
		@dir = Dir.mktmpdir('risu_engagement_loading')
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def load(yaml)
		file = File.join(@dir, "risu_engagement.yml")
		File.write(file, yaml)
		Risu::Base::EngagementConfig.new(file)
	end

	test "unquoted dates are accepted" do
		config = load(<<~YAML)
			pen_test:
			  start_date: 2026-01-01
			  end_date: 2026-01-15
		YAML

		assert_equal Date.new(2026, 1, 1), config.pen_test_start_date
		assert_equal Date.new(2026, 1, 15), config.pen_test_end_date
	end

	test "quoted dates are accepted" do
		config = load(<<~YAML)
			pen_test:
			  start_date: "2026-01-01"
		YAML

		assert_equal Date.new(2026, 1, 1), config.pen_test_start_date
	end

	test "unquoted timestamps are accepted as dates" do
		config = load(<<~YAML)
			pen_test:
			  start_date: 2026-01-01 09:30:00
		YAML

		assert_equal Date.new(2026, 1, 1), config.pen_test_start_date
	end

	test "unquoted engagement dates are available through the accessors" do
		config = load(<<~YAML)
			engagement:
			  external_date: 2026-02-01
			  previous_scan_date: 2025-11-01
		YAML

		assert_equal "2026-02-01", config.external_date.to_s
		assert_equal "2025-11-01", config.previous_scan_date.to_s
	end

	test "an empty file loads the defaults" do
		config = load("")

		assert_equal false, config.pen_test_enabled?
	end

	test "arbitrary object tags are rejected" do
		assert_raises(Psych::DisallowedClass) do
			load("engagement: !ruby/object:OpenStruct\n  table: {}\n")
		end
	end

	test "aliases are rejected" do
		assert_raises(Psych::AliasesNotEnabled) do
			load("base: &base\n  enabled: true\npen_test: *base\n")
		end
	end

	test "a top level that is not a mapping is rejected" do
		error = assert_raises(ArgumentError) { load("- just\n- a list\n") }

		assert_match(/must be a YAML mapping/, error.message)
	end

	test "DEFAULTS is frozen throughout" do
		defaults = Risu::Base::EngagementConfig::DEFAULTS

		assert defaults.frozen?
		assert defaults["phishing"]["campaigns"].frozen?
		assert defaults["pen_test"]["targets"].frozen?
	end

	test "mutating nested data on one instance does not leak into another or DEFAULTS" do
		first = Risu::Base::EngagementConfig.new(File.join(@dir, "missing-1.yml"))

		first.campaigns << { "name" => "synthetic campaign" }
		first.pen_test_findings << { "title" => "synthetic finding" }
		first.data["pen_test"]["targets"]["synthetic"] = ["192.0.2.1"]
		first.recommendations << "synthetic recommendation"
		first.data["engagement"]["confidentiality_level"] << " (modified)"

		second = Risu::Base::EngagementConfig.new(File.join(@dir, "missing-2.yml"))

		assert_equal [], second.campaigns
		assert_equal [], second.pen_test_findings
		assert_equal({}, second.data["pen_test"]["targets"])
		assert_equal [], second.recommendations
		assert_equal "Confidential", second.confidentiality_level

		defaults = Risu::Base::EngagementConfig::DEFAULTS
		assert_equal [], defaults["phishing"]["campaigns"]
		assert_equal [], defaults["pen_test"]["findings"]
		assert_equal({}, defaults["pen_test"]["targets"])
		assert_equal [], defaults["recommendations"]
	end

	test "a loaded config does not share nested defaults with other instances" do
		first = load("pen_test:\n  enabled: true\n")
		first.pen_test_findings << { "title" => "synthetic finding" }

		second = load("pen_test:\n  enabled: true\n")

		assert_equal [], second.pen_test_findings
	end

	test "nested sections are merged with their defaults" do
		config = load("pen_test:\n  enabled: true\n")

		assert config.pen_test_enabled?
		assert_equal "Low", config.data["pen_test"]["overall_risk"]
		assert_equal [], config.data["pen_test"]["findings"]
	end
end
