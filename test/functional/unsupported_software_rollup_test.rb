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

# Unsupported software must stay in the unsupported_software report after a
# rollup post processor has replaced its findings.
class UnsupportedSoftwareRollupTest < ActiveSupport::TestCase
	include Risu::Models

	JAVA_UNSUPPORTED = 55958

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@host = Host.create!(:name => "192.0.2.20", :ip => "192.0.2.20", :start => Time.utc(2026, 11, 1))
		Plugin.create!(:id => JAVA_UNSUPPORTED, :plugin_name => "Oracle Java JRE Unsupported Version Detection",
			:unsupported_by_vendor => true, :risk_factor => "High")
		Item.create!(:host_id => @host.id, :plugin_id => JAVA_UNSUPPORTED, :port => 0, :severity => 3, :rollup_finding => false)

		@template = Risu::Templates::UnsupportedSoftware.new
		@output_dir = Dir.mktmpdir('risu_unsupported_rollup')
	end

	def teardown
		FileUtils.rm_rf(@output_dir)
	end

	def render
		output = File.join(@output_dir, "unsupported_software.pdf")
		manager = Risu::Base::TemplateManager.new("risu/templates")
		Risu::Base::Templater.new("unsupported_software", nil, output, manager).generate
		output
	end

	test "the Java rollup owns the unsupported Java plugin" do
		assert_includes Risu::Parsers::Nessus::PostProcess::Java.new.info[:plugin_ids], JAVA_UNSUPPORTED
	end

	test "unsupported Java is reported before and after the Java rollup runs" do
		assert_equal({ JAVA_UNSUPPORTED => [@host.id] }, @template.plugin_host_map)
		assert File.exist?(render)

		Risu::Parsers::Nessus::PostProcess::Java.new.run
		assert_equal(-1, Item.find_by(:plugin_id => JAVA_UNSUPPORTED).severity, "the rollup should have hidden the original finding")

		assert_equal({ JAVA_UNSUPPORTED => [@host.id] }, @template.plugin_host_map)
		assert File.exist?(render)
	end

	test "running the rollup twice still reports the original plugin once" do
		2.times { Risu::Parsers::Nessus::PostProcess::Java.new.run }

		assert_equal [JAVA_UNSUPPORTED], @template.active_plugins
		assert_equal [@host.id], @template.plugin_host_map[JAVA_UNSUPPORTED]
	end

	test "the rollup item itself is not reported as unsupported software" do
		Risu::Parsers::Nessus::PostProcess::Java.new.run
		rollup_id = Risu::Parsers::Nessus::PostProcess::Java.new.info[:plugin_id]

		assert_equal false, @template.active_plugins.include?(rollup_id)
	end
end
