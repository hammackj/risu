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

# Host.sorted must order a mix of IPv4 and IPv6 hosts instead of raising.
class HostSortingTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)

		Report.title = "Test"
		Report.author = "Test"
		Report.company = "Test"
		Report.classification = "Test"
	end

	def hosts(*ips)
		ips.each { |ip| Host.create!(:name => ip, :ip => ip, :start => Time.utc(2026, 11, 1)) }
	end

	def sorted_ips
		Host.sorted.map(&:ip)
	end

	test "IPv4 hosts are sorted numerically" do
		hosts("192.0.2.10", "192.0.2.9", "10.0.0.1", "192.0.2.100")

		assert_equal ["10.0.0.1", "192.0.2.9", "192.0.2.10", "192.0.2.100"], sorted_ips
	end

	test "IPv6 hosts are sorted numerically" do
		hosts("2001:db8::10", "2001:db8::9", "::1")

		assert_equal ["::1", "2001:db8::9", "2001:db8::10"], sorted_ips
	end

	test "mixed IPv4 and IPv6 hosts sort IPv4 first, then IPv6" do
		hosts("2001:db8::1", "192.0.2.2", "fe80::1", "192.0.2.1")

		assert_equal ["192.0.2.1", "192.0.2.2", "2001:db8::1", "fe80::1"], sorted_ips
	end

	test "equivalent IPv6 text forms sort together in a stable order" do
		hosts("2001:db8::2", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1")

		assert_equal ["2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", "2001:db8::2"], sorted_ips
	end

	test "addresses that cannot be parsed sort last instead of raising" do
		hosts("not-an-ip", "192.0.2.1", "2001:db8::1")

		assert_equal ["192.0.2.1", "2001:db8::1", "not-an-ip"], sorted_ips
	end

	test "hosts without an address are left out" do
		hosts("192.0.2.1")
		Host.create!(:name => "no-ip")

		assert_equal ["192.0.2.1"], sorted_ips
	end

	["assets", "host_summary"].each do |name|
		test "#{name} renders with mixed IPv4 and IPv6 hosts" do
			hosts("2001:db8::1", "192.0.2.1")

			Dir.mktmpdir('risu_host_sorting') do |dir|
				output = File.join(dir, "#{name}.pdf")
				manager = Risu::Base::TemplateManager.new("risu/templates")
				Risu::Base::Templater.new(name, nil, output, manager).generate

				assert File.size?(output)
			end
		end
	end
end
