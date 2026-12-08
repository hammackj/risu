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

# PhishingResultsReader returns one table row per CSV row.
class PhishingResultsReaderTest < ActiveSupport::TestCase
	Reader = Risu::Base::Engagement::PhishingResultsReader

	test "rows are read as name, ip, email and status" do
		Dir.mktmpdir do |dir|
			path = File.join(dir, "phishing.csv")
			File.write(path, "status,name,email,ip\nClicked Link,Jane Analyst,jane@example.com,192.0.2.1\nEmail Opened,John Analyst,john@example.com,192.0.2.2\n")

			assert_equal [
				["Jane Analyst", "192.0.2.1", "jane@example.com", "Clicked Link"],
				["John Analyst", "192.0.2.2", "john@example.com", "Email Opened"]
			], Reader.new(path: path).call
		end
	end

	test "a missing or unset file reads as no results" do
		assert_equal [], Reader.new(path: nil).call
		assert_equal [], Reader.new(path: "/nonexistent/phishing.csv").call
	end
end
