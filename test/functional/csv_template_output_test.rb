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
require 'csv'

# CSV reports must keep one record per finding with a stable number of
# columns whatever the scanner put in a field, and must not let scanner
# controlled text be evaluated as a spreadsheet formula.
class CSVTemplateOutputTest < ActiveSupport::TestCase
	include Risu::Models

	TEMPLATES = {
		"host_findings_csv" => 8,
		"host_findings_csv_older_than" => 10
	}

	def setup
		setup_test_database(false)
		@dir = Dir.mktmpdir('risu_csv_templates')
		@manager = Risu::Base::TemplateManager.new "risu/templates"
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def add_finding(host_attrs, plugin_attrs, item_name)
		host = Host.create!({ :name => "host#{Host.count}" }.merge(host_attrs))
		plugin = Plugin.create!({ :id => 990500 + Plugin.count, :risk_factor => "Critical", :cvss_base_score => 9.8, :vuln_publication_date => Date.new(2020, 1, 1) }.merge(plugin_attrs))
		Item.create!(:host_id => host.id, :plugin_id => plugin.id, :severity => 4, :plugin_name => item_name)
	end

	def render(name)
		path = File.join(@dir, "#{name}.csv")
		Risu::Base::Templater.new(name, Report, path, @manager).generate
		CSV.read(path, encoding: "UTF-8")
	end

	test "commas, quotes, line breaks and non-ASCII text round trip with a stable column count" do
		add_finding(
			{ :ip => "192.0.2.60", :fqdn => "review,example.com", :netbios => "NAME \"QUOTED\"", :mac => "00:11:22:33:44:55,66:77:88:99:aa:bb" },
			{ :solution => "Line one\r\nLine two, with comma \"and quotes\"" },
			"Überprüfung – ünïcödé, finding"
		)

		TEMPLATES.each do |name, columns|
			rows = render(name)

			assert_equal 2, rows.size, name
			assert(rows.all? { |row| row.size == columns }, "#{name}: #{rows.map(&:size)}")

			row = rows[1]
			assert_equal ["192.0.2.60", "review,example.com", "NAME \"QUOTED\"", "00:11:22:33:44:55,66:77:88:99:aa:bb",
				"Überprüfung – ünïcödé, finding", "Critical", "9.8", "Line one\r\nLine two, with comma \"and quotes\""], row.first(8), name
		end
	end

	test "formula-like values in every scanner controlled field are neutralized" do
		add_finding(
			{ :ip => "=1+1", :fqdn => "+cmd|' /C calc'!A0", :netbios => "-2+3", :mac => "@SUM(A1:A2)" },
			{ :solution => "\t=HYPERLINK(\"http://example.invalid\")" },
			"\r=evil"
		)

		TEMPLATES.each do |name, columns|
			row = render(name)[1]

			assert_equal columns, row.size, name
			assert_equal ["'=1+1", "'+cmd|' /C calc'!A0", "'-2+3", "'@SUM(A1:A2)", "'\r=evil"], row.first(5), name
			assert_equal "'\t=HYPERLINK(\"http://example.invalid\")", row[7], name
		end
	end

	test "regenerating a CSV template replaces the previous report" do
		add_finding({ :ip => "192.0.2.61" }, {}, "First")
		render("host_findings_csv")

		Item.delete_all
		add_finding({ :ip => "192.0.2.62" }, {}, "Second")
		rows = render("host_findings_csv")

		assert_equal 2, rows.size
		assert_equal "192.0.2.62", rows[1][0]
	end

	test "spreadsheet_safe leaves numbers, nil and ordinary text alone" do
		safe = Risu::Renderers::CSVRenderer.method(:spreadsheet_safe)

		assert_equal(-1.5, safe.call(-1.5))
		assert_nil safe.call(nil)
		assert_equal "192.0.2.1", safe.call("192.0.2.1")
		assert_equal "a=b", safe.call("a=b")
	end
end
