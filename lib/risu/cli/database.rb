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

module Risu
	module CLI

		# Connects to, migrates and tests the configured database.
		#
		# Errors are raised as Database::Error with the message to show the
		# user and, optionally, more detail for --debug; nothing here prints or
		# exits.
		class Database
			# A database operation that failed
			class Error < StandardError
				# @return [String, nil] extra detail to print with --debug
				attr_reader :debug_detail

				# @param message [String] the message for the user
				# @param debug_detail [String, nil]
				def initialize(message, debug_detail: nil)
					super(message)
					@debug_detail = debug_detail
				end
			end

			# The configuration has no database adapter
			class InvalidAdapter < Error
				def initialize
					super("[!] Invalid database adapter, please check your configuration file")
				end
			end

			# @param config [Hash] the database section of the configuration
			def initialize(config)
				@config = config || {}
			end

			# Connects to the database and makes sure its indexes exist.
			#
			# The adapter's journaling and synchronous settings are kept. Turning
			# them off makes rollback undefined and lets an interrupted import
			# corrupt the assessment database.
			#
			# @return [ActiveRecord::ConnectionAdapters::AbstractAdapter]
			# @raise [InvalidAdapter] if no adapter is configured
			# @raise [Error] if the connection fails
			def connect
				raise InvalidAdapter if @config["adapter"].nil?

				begin
					ActiveRecord::Base.establish_connection(@config)
					connection = ActiveRecord::Base.connection

					require 'risu/base/schema'
					Risu::Base::Schema.ensure_indexes(connection)

					connection
				rescue ActiveRecord::AdapterNotSpecified, ActiveRecord::AdapterNotFound => e
					raise Error.new("[!] Database adapter not found, please check your configuration file", debug_detail: "#{e.message}\n #{e.backtrace}")
				rescue ActiveRecord::NoDatabaseError => e
					raise Error.new("[!] Database not found. Please check your configuration file", debug_detail: "#{e.message}\n #{e.backtrace}")
				rescue SQLite3::Exception => e
					raise Error.new("[!] Unable to open database. Please check your configuration file", debug_detail: "#{e.message}\n #{e.backtrace}")
				rescue => e
					raise Error.new("[!] Exception (#{e.class})! #{e.message}\n #{e.backtrace}")
				end
			end

			# @return [Boolean] whether ActiveRecord reports a connection
			def connected?
				ActiveRecord::Base.connected? == true
			end

			# Creates (:up) or drops (:down) the risu tables. Creating them also
			# records the risu version in the database.
			#
			# @param direction [Symbol] :up or :down
			# @raise [InvalidAdapter] if no adapter is configured
			# @raise [Error] if the migration fails, for example because the
			#   tables already exist
			def migrate(direction)
				raise InvalidAdapter if @config["adapter"].nil?

				begin
					ActiveRecord::Base.establish_connection(@config)
					require 'risu/base/schema'
					Risu::Base::Schema.migrate(direction)

					Risu::Models::Version.create(:version => Risu::VERSION) if direction == :up
				rescue ActiveRecord::AdapterNotSpecified, ActiveRecord::AdapterNotFound => e
					raise Error.new("[!] Database adapter not found, please check your configuration file", debug_detail: "#{e.message}\n #{e.backtrace}")
				rescue => e
					# Includes SQLite3::SQLException, e.g. creating tables that exist
					raise Error.new("[!] Unable to #{direction == :up ? 'create' : 'drop'} tables: #{e.message}", debug_detail: e.backtrace.join("\n"))
				end
			end
		end
	end
end
