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

# Debug output must never contain database credentials.
class DebugConfigOutputTest < ActiveSupport::TestCase
	SECRET = "synthetic-secret-marker"

	def debug_output(database)
		app = Risu::CLI::Application.new
		app.instance_variable_get(:@options)[:debug] = true
		yaml = { "report" => { "title" => "T" }, "database" => database }.to_yaml

		out, _err = capture_io { app.load_config(yaml, true) }
		out
	end

	test "a password key is not printed" do
		out = debug_output("adapter" => "mysql2", "host" => "db.example.com", "password" => SECRET)

		assert_no_match(/#{SECRET}/, out)
		assert_match(/db\.example\.com/, out)
		assert_match(/"password"/, out, "the setting's name is listed")
	end

	test "a password in a URL is not printed" do
		out = debug_output("adapter" => "mysql2", "url" => "mysql2://review:#{SECRET}@db.example.com:3307/review")

		assert_no_match(/#{SECRET}/, out)
		assert_no_match(/review:/, out)
		assert_match(%r{mysql2://\[REDACTED\]@db\.example\.com:3307/review}, out)
	end

	test "password query parameters in a URL are not printed" do
		out = debug_output("adapter" => "postgresql", "url" => "postgresql://db.example.com/review?password=#{SECRET}&sslmode=require")

		assert_no_match(/#{SECRET}/, out)
		assert_match(%r{postgresql://db\.example\.com/review\?\[REDACTED\]}, out)
	end

	test "other credential-bearing settings are listed by name only" do
		out = debug_output("adapter" => "mysql2", "username" => SECRET, "sslkey" => "/keys/#{SECRET}.pem", "variables" => { "secret" => SECRET })

		assert_no_match(/#{SECRET}/, out)
		assert_match(/sslkey/, out)
		assert_match(/username/, out)
	end

	test "an unparsable URL is redacted entirely" do
		out = debug_output("adapter" => "mysql2", "url" => "not a url #{SECRET}")

		assert_no_match(/#{SECRET}/, out)
	end

	test "useful settings stay visible" do
		out = debug_output("adapter" => "sqlite3", "database" => "assessment.db", "timeout" => 5000)

		assert_match(/sqlite3/, out)
		assert_match(/assessment\.db/, out)
		assert_match(/5000/, out)
		assert_equal "sqlite3:db/assessment.sqlite3", Risu::CLI::Application.redact_database_url("sqlite3:db/assessment.sqlite3")
	end
end
