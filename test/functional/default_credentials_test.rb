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

# The default credentials report must include findings Nessus flags with
# default_account, not only a fixed list of plugin IDs.
class DefaultCredentialsTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@host = Host.create!(:name => "192.0.2.90", :ip => "192.0.2.90", :start => Time.utc(2026, 11, 1))
		@other = Host.create!(:name => "192.0.2.91", :ip => "192.0.2.91", :start => Time.utc(2026, 11, 1))
	end

	def finding(plugin_id, name, host: @host, severity: 4, default_account: nil)
		Plugin.find_or_create_by!(:id => plugin_id) do |plugin|
			plugin.plugin_name = name
			plugin.risk_factor = "Critical"
			plugin.default_account = default_account
		end
		Item.create!(:host_id => host.id, :plugin_id => plugin_id, :port => 22, :severity => severity, :rollup_finding => false, :plugin_name => name)
	end

	# Text the report writes, and the headings of its detailed findings.
	def rendered
		template = Risu::Templates::DefaultCredentialsReport.new
		document = Prawn::Document.new
		template.output = document
		template.page_count = 1
		lines = []
		template.define_singleton_method(:text) { |value, *| lines << value.to_s }
		template.define_singleton_method(:heading2) { |value, *| lines << "## #{value}" }
		template.render(document)
		lines
	end

	test "an unlisted plugin flagged default_account is reported" do
		finding(990901, "Synthetic Default Login", :default_account => true)

		lines = rendered

		assert_includes lines, "## Synthetic Default Login"
		assert_equal false, lines.any? { |line| line.include?("No default credentials") }
	end

	test "an unlisted plugin flagged false or not flagged is not reported" do
		finding(990902, "Synthetic Not Default", :default_account => false)
		finding(990903, "Synthetic Unknown", :default_account => nil)

		assert_includes rendered, "No default credentials were detected on the network."
	end

	test "a legacy listed plugin is reported without the flag" do
		finding(10862, "Microsoft SQL Server sa Account Default Blank Password")

		assert_includes rendered, "## Microsoft SQL Server sa Account Default Blank Password"
	end

	test "a flagged finding hidden by a rollup is still reported under its own plugin" do
		finding(990904, "Synthetic Default Login", :default_account => true)
		finding(990904, "Synthetic Default Login", :host => @other, :severity => 3)

		processor = Risu::Base::PostProcessBase.new
		processor.info = { :description => "Synthetic rollup", :plugin_id => -990009, :plugin_name => "Synthetic Rollup",
			:item_name => "Update Synthetic", :plugin_ids => [990904] }
		processor.run
		assert_equal [-1], Item.where(:plugin_id => 990904).distinct.pluck(:severity)

		template = Risu::Templates::DefaultCredentialsReport.new
		findings = template.default_credential_findings_by_plugin

		assert_equal [[990904, [@host.id, @other.id].sort]], findings.map { |plugin, items| [plugin.id, items.map(&:host_id).sort] }
		assert_includes rendered, "## Synthetic Default Login"
	end

	test "the report renders to a PDF" do
		finding(990905, "Synthetic Default Login", :default_account => true)

		Dir.mktmpdir('risu_default_credentials') do |dir|
			output = File.join(dir, "default_credentials.pdf")
			manager = Risu::Base::TemplateManager.new("risu/templates")
			Risu::Base::Templater.new("default_credentials", nil, output, manager).generate
			assert File.size?(output)
		end
	end
end
