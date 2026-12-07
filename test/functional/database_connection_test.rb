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

# Application#db_connect must leave SQLite's journaling and durability
# settings intact so transactions can roll back safely.
class DatabaseConnectionTest < ActiveSupport::TestCase

	def setup
		@dir = Dir.mktmpdir('risu_db_connect')
		@db_file = File.join(@dir, 'assessment.db')

		@app = Risu::CLI::Application.new
		@app.load_config({
			"report" => { "author" => "TEST" },
			"database" => { "adapter" => "sqlite3", "database" => @db_file }
		}.to_yaml, true)
		@app.db_connect
		@app.migrate(:up)
	end

	def teardown
		# Restore the shared in-memory test database for the rest of the suite
		setup_test_database
		FileUtils.rm_rf(@dir)
	end

	test "db_connect keeps journaling enabled on a file backed sqlite database" do
		journal = ActiveRecord::Base.connection.select_value("PRAGMA journal_mode")

		assert_not_equal "off", journal.to_s.downcase
	end

	test "db_connect keeps synchronous writes enabled on a file backed sqlite database" do
		synchronous = ActiveRecord::Base.connection.select_value("PRAGMA synchronous").to_i

		assert_operator synchronous, :>, 0
	end

	test "a failed transaction rolls back on a file backed sqlite database" do
		before = Host.count

		assert_raises(RuntimeError) do
			ActiveRecord::Base.transaction do
				Host.create!(:name => "rollback-host")
				raise "simulated failure"
			end
		end

		assert_equal before, Host.count
	end
end
