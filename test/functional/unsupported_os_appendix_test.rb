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

# The unsupported OS appendix section must say whether it listed anything and
# write nothing at all when it did not.
class UnsupportedOsAppendixTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)
	end

	# Runs the section and returns its result and the text and headings it wrote.
	def appendix
		template = Risu::Templates::HostInventory.new
		document = Prawn::Document.new
		template.output = document
		template.page_count = 1
		lines = []
		template.define_singleton_method(:text) { |value, *| lines << value.to_s }
		template.define_singleton_method(:heading2) { |value, *| lines << "## #{value}" }
		[template.unsupported_os_appendix_section, lines]
	end

	test "nothing is written when no host runs an unsupported OS" do
		Host.create!(:name => "192.0.2.40", :ip => "192.0.2.40", :os => "Microsoft Windows Server 2022 Standard")

		listed, lines = appendix

		assert_equal false, listed
		assert_empty lines
	end

	test "an unsupported OS is listed and the section ends with a blank line" do
		Host.create!(:name => "192.0.2.41", :ip => "192.0.2.41", :os => "Microsoft Windows XP Professional")

		listed, lines = appendix

		assert_equal true, listed
		assert_equal "## Unsupported Windows XP Installations", lines.first
		assert_equal "\n", lines.last
	end
end
