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

# Anonymous SMB share findings must be classified one at a time: a host
# without login metadata must not wipe out the other findings.
class AnonymousSmbSharesTest < ActiveSupport::TestCase
	include Risu::Models

	PLUGIN_ID = 42411

	# A minimal custom template that uses the shared SMB helpers.
	class SmbTemplate < Risu::Base::TemplateBase
		include Risu::Templates::TemplateHelper

		attr_reader :lines

		def initialize
			@template_info = { :name => "test_smb_shares", :author => "test", :version => "0.0.1", :renderer => "PDF", :description => "test" }
			@lines = []
		end

		def text(value, *)
			@lines << value.to_s
		end

		def heading2(value, *)
			@lines << "## #{value}"
		end

		def render(output)
			anon_smb_section
		end
	end

	def setup
		setup_test_database(false)
		Plugin.create!(:id => PLUGIN_ID, :plugin_name => Risu::Templates::SharesTemplateHelper::SMB_SHARES_PLUGIN_NAME)
		@template = SmbTemplate.new
	end

	def host(name, login: :none)
		host = Host.create!(:name => name, :ip => name)
		HostProperty.create!(:host_id => host.id, :name => "smb-login-used", :value => login) unless login == :none
		host
	end

	def finding(host, output)
		Item.create!(:host_id => host.id, :plugin_id => PLUGIN_ID, :port => 445, :severity => 2, :plugin_output => output)
	end

	def rendered_hosts
		document = Prawn::Document.new
		@template.output = document
		@template.render(document)
		@template.lines.each_cons(2).select { |label, _| label == "Host" }.map(&:last)
	end

	test "a host without login metadata does not reset the count, in either order" do
		known = host("192.0.2.1", :login => "EXAMPLE\\scanner")
		unknown = host("192.0.2.2")

		finding(known, "The following shares can be accessed as ANONYMOUS :\n- public")
		finding(unknown, "The following shares can be accessed as ANONYMOUS :\n- public")
		assert_equal 2, @template.anon_smb_count

		Item.delete_all
		finding(unknown, "The following shares can be accessed as ANONYMOUS :\n- public")
		finding(known, "The following shares can be accessed as ANONYMOUS :\n- public")
		assert_equal 2, @template.anon_smb_count
		assert_equal true, @template.shares_section_has_findings?
	end

	test "a finding accessed as the scan's own login is excluded" do
		known = host("192.0.2.1", :login => "EXAMPLE\\scanner")
		finding(known, "The following shares can be accessed as scanner :\n- c$")

		assert_equal 0, @template.anon_smb_count
	end

	test "a login without a domain is matched too" do
		known = host("192.0.2.1", :login => "scanner")
		finding(known, "The following shares can be accessed as scanner :\n- c$")

		assert_equal 0, @template.anon_smb_count
	end

	test "a blank login, missing host or nil output keeps the finding" do
		blank = host("192.0.2.3", :login => "  ")
		finding(blank, "The following shares can be accessed as  :\n- public")
		finding(host("192.0.2.4"), nil)
		Item.create!(:host_id => 999_999, :plugin_id => PLUGIN_ID, :port => 445, :severity => 2, :plugin_output => "orphan")

		assert_equal 3, @template.anon_smb_count
	end

	test "the section renders every anonymous finding and skips the scan's own" do
		known = host("192.0.2.1", :login => "EXAMPLE\\scanner")
		unknown = host("192.0.2.2")
		finding(known, "The following shares can be accessed as scanner :\n- c$")
		finding(known, "The following shares can be accessed as ANONYMOUS :\n- public")
		finding(unknown, nil)

		assert_equal ["192.0.2.1", "192.0.2.2"], rendered_hosts
		assert_includes @template.lines, "## Anonymous SMB Share Detection"
	end

	test "nothing is rendered or counted when the plugin is not in the database" do
		Plugin.delete_all

		assert_equal 0, @template.anon_smb_count
		assert_empty rendered_hosts
	end
end
