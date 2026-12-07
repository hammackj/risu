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

# Reports must render when the scan start time is unknown: an empty
# database, or a scan imported without HOST_START.
class ScanDateTest < ActiveSupport::TestCase
	include Risu::Models

	# Templates that print the scan date.
	TEMPLATES = Dir[File.join(RISU_ROOT, "lib/risu/templates/*.rb")].select { |f| File.read(f).include?("Report.scan_date") }.map do |f|
		File.read(f)[/:name\s*=>\s*"([^"]+)"/, 1]
	end.compact.sort.freeze

	def setup
		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"

		@dir = Dir.mktmpdir('risu_scan_date')
		@manager = Risu::Base::TemplateManager.new("risu/templates")
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def render(name)
		output = File.join(@dir, "#{name}.pdf")
		Risu::Base::Templater.new(name, nil, output, @manager).generate
	end

	test "the scan date is nil and shown as Unknown for an empty database" do
		setup_test_database(false)

		assert_nil Report.scan_date
		assert_equal "Unknown", Report.scan_date_text
		assert_equal "Unknown", Report.scan_date_text('%B %d, %Y')
		assert_equal "an unknown date", Report.scan_date_text(unknown: "an unknown date")
	end

	test "the scan date is the first host's start time when known" do
		setup_test_database(false)
		Host.create!(:name => "192.0.2.1", :ip => "192.0.2.1")
		Host.create!(:name => "192.0.2.2", :ip => "192.0.2.2", :start => Time.utc(2026, 3, 4, 5, 6, 7))
		Host.create!(:name => "192.0.2.3", :ip => "192.0.2.3", :start => Time.utc(2026, 5, 1))

		assert_equal Time.utc(2026, 3, 4, 5, 6, 7), Report.scan_date
		assert_equal "March 04, 2026", Report.scan_date_text('%B %d, %Y')
		assert_equal Time.utc(2026, 3, 4, 5, 6, 7).to_s, Report.scan_date_text
	end

	test "the templates that print the scan date were found" do
		assert_operator TEMPLATES.size, :>=, 20
	end

	TEMPLATES.each do |name|
		test "#{name} renders when no host has a start time" do
			setup_test_database
			Host.update_all(:start => nil)

			assert_includes [:generated, :skipped], render(name)
		end
	end
end
