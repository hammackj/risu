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

# A report skipped for lack of data must not leave an earlier report at the
# output path, where it would pass for the current result.
class TemplaterSkipTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@dir = Dir.mktmpdir('risu_templater_skip')
		@output = File.join(@dir, 'unsupported_software.pdf')
		@manager = Risu::Base::TemplateManager.new("risu/templates")

		host = Host.create!(:name => "192.0.2.40", :ip => "192.0.2.40", :start => Time.utc(2026, 11, 1))
		Plugin.create!(:id => 990401, :plugin_name => "Synthetic Product Unsupported Version Detection",
			:unsupported_by_vendor => true, :risk_factor => "High")
		@item = Item.create!(:host_id => host.id, :plugin_id => 990401, :port => 0, :severity => 3, :rollup_finding => false)
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def generate
		Risu::Base::Templater.new("unsupported_software", nil, @output, @manager).generate
	end

	test "a report with data is generated" do
		assert_equal :generated, generate
		assert File.file?(@output)
	end

	test "a skipped report removes the report from an earlier run" do
		generate
		@item.destroy

		assert_equal :skipped, generate
		assert_equal false, File.exist?(@output)
	end

	test "a skipped report with no earlier report writes nothing" do
		@item.destroy

		assert_equal :skipped, generate
		assert_empty Dir.children(@dir)
	end

	test "a skipped report does not remove a directory at the output path" do
		@item.destroy
		FileUtils.mkdir_p(@output)

		assert_equal :skipped, generate
		assert File.directory?(@output)
	end

	test "a failed render keeps the earlier report" do
		generate
		before = File.binread(@output)

		template = Risu::Templates::UnsupportedSoftware
		template.class_eval do
			alias_method :__original_render, :render
			define_method(:render) { |output| raise "simulated render failure" }
		end

		begin
			assert_raises(RuntimeError) { generate }
		ensure
			template.class_eval do
				alias_method :render, :__original_render
				remove_method :__original_render
			end
		end

		assert_equal before, File.binread(@output)
	end
end
