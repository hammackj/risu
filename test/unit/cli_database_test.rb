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

# Database raises errors with the message to show instead of printing and
# exiting.
class CliDatabaseTest < ActiveSupport::TestCase
	Database = Risu::CLI::Database

	def teardown
		# Leave the suite on its usual in-memory database
		setup_test_database(false)
	end

	test "no adapter is an InvalidAdapter error" do
		assert_raises(Database::InvalidAdapter) { Database.new("database" => "a.db").connect }
		assert_raises(Database::InvalidAdapter) { Database.new({}).migrate(:up) }
		assert_raises(Database::InvalidAdapter) { Database.new(nil).connect }
	end

	test "an unknown adapter is reported with debug detail" do
		error = assert_raises(Database::Error) { Database.new("adapter" => "no_such_adapter").connect }

		assert_equal "[!] Database adapter not found, please check your configuration file", error.message
		refute_nil error.debug_detail
	end

	test "creating tables that exist is reported as a failed create" do
		Dir.mktmpdir do |dir|
			database = Database.new("adapter" => "sqlite3", "database" => File.join(dir, "a.db"))
			database.migrate(:up)
			assert_equal Risu::VERSION, Risu::Models::Version.last.version
			assert database.connected?

			error = assert_raises(Database::Error) { database.migrate(:up) }
			assert_match(/\A\[!\] Unable to create tables: /, error.message)

			database.migrate(:down)
			refute ActiveRecord::Base.connection.table_exists?(:hosts)
		end
	end
end
