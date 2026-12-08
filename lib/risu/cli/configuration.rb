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

		# The risu configuration file (risu.cfg): creating a blank one, safely
		# parsing it, and the database settings that are safe to print.
		#
		# Nothing here prints or exits; Application decides how to report
		# errors.
		class Configuration
			# Report fields templates print as text. Each defaults to "" when the
			# configuration leaves it out, so templates never get nil.
			REPORT_TEXT_FIELDS = ["author", "title", "company", "classification", "network", "owner", "location"].freeze

			# Classes allowed in a configuration file besides the basic YAML
			# types: unquoted dates (2026-01-01) and timestamps.
			PERMITTED_CLASSES = [Date, Time].freeze

			# Database settings that are safe to print in debug output.
			LOGGABLE_DATABASE_KEYS = ["adapter", "host", "port", "database", "socket", "encoding", "pool", "timeout"].freeze

			# The file --create-config-file writes
			TEMPLATE = <<~CFG.freeze
				report:
				  author: 
				  title: 
				  company: 
				  network: 
				  owner: 
				  location: 
				  classification: 

				database:
				  adapter: 
				  host: 
				  port: 
				  database: 
				  username: 
				  password: 
				  timeout: 

			CFG

			# A configuration file that does not exist
			class MissingFile < StandardError; end

			# @return [Hash] the database section, connection settings
			attr_reader :database

			# @return [Hash] the report section, see .parse
			attr_reader :report

			# @param database [Hash]
			# @param report [Hash]
			def initialize(database, report)
				@database = database
				@report = report
			end

			# Writes a blank configuration file, readable only by its owner since
			# it can hold database credentials.
			#
			# @param file [String]
			def self.create(file)
				File.open(file, 'w+', 0600) { |f| f.write(TEMPLATE) }
			end

			# Reads and parses a configuration file.
			#
			# @param file [String]
			# @return [Configuration]
			# @raise [MissingFile] if the file does not exist
			# @raise (see .parse)
			def self.load(file)
				raise MissingFile, "Configuration file does not exist!" unless File.exist?(file)

				parse(File.read(file))
			end

			# Safely parses configuration YAML and checks its structure.
			#
			# The top level and the database section must be mappings. The
			# report section is optional and must be a mapping when present. Its
			# text fields (REPORT_TEXT_FIELDS) default to "" when missing, empty
			# values become "" (rather than a "No <field>" placeholder that would
			# render in reports), and dates and numbers become strings, since
			# templates use the values as text. Other values, such as lists of
			# stakeholders, are kept as they are.
			#
			# @param yaml [String] the configuration YAML
			# @return [Configuration]
			# @raise [ArgumentError] if the structure is wrong
			# @raise [Psych::Exception] for invalid YAML, aliases or disallowed
			#   classes
			def self.parse(yaml)
				config = YAML.safe_load(yaml, permitted_classes: PERMITTED_CLASSES, aliases: false)

				unless config.is_a?(Hash)
					raise ArgumentError, "the configuration must be a YAML mapping with database and report sections"
				end

				database = config["database"]
				unless database.is_a?(Hash)
					raise ArgumentError, "the database section must be a mapping of connection settings, got #{database.nil? ? 'nothing' : database.class}"
				end

				report = config["report"] || {}
				unless report.is_a?(Hash)
					raise ArgumentError, "the report section must be a mapping, got #{report.class}"
				end

				new(database, normalize_report(report))
			end

			# Report text fields default to "", and nil, dates, times, numbers and
			# booleans become strings.
			#
			# @param report [Hash]
			# @return [Hash]
			def self.normalize_report(report)
				report = REPORT_TEXT_FIELDS.to_h { |field| [field, ""] }.merge(report)

				report.transform_values do |value|
					case value
					when nil then ""
					# YAML reads a timestamp without a zone as UTC, keep it in UTC
					when Time then value.utc.strftime("%Y-%m-%d %H:%M:%S UTC")
					when Date, Numeric, true, false then value.to_s
					else value
					end
				end
			end

			# The database settings as they may be shown in debug output.
			#
			# Only settings known to hold no secrets are shown with their
			# values. A connection URL is shown without its user, password and
			# query string. Any other setting (password, username, SSL keys and
			# so on) is listed by name only.
			#
			# @param database [Hash] the database section of the configuration
			# @return [Hash]
			def self.loggable_database_config(database)
				shown = database.slice(*LOGGABLE_DATABASE_KEYS)
				shown["url"] = redact_database_url(database["url"]) if database.key?("url")

				hidden = database.keys - shown.keys
				shown["other settings (not shown)"] = hidden.sort unless hidden.empty?

				shown
			end

			# A database URL without credentials or query parameters.
			#
			# @param url [String]
			# @return [String] scheme, host, port and path, or "[REDACTED]" when
			#   the URL cannot be parsed
			def self.redact_database_url(url)
				uri = URI.parse(url.to_s)
				return "[REDACTED]" if uri.scheme.nil?

				# sqlite3:path/to/file.db style URLs have no authority part.
				return "#{uri.scheme}:#{uri.opaque}" unless uri.opaque.nil?

				redacted = "#{uri.scheme}://"
				redacted << "[REDACTED]@" unless uri.userinfo.nil?
				redacted << uri.host.to_s
				redacted << ":#{uri.port}" if uri.port && uri.port != uri.default_port
				redacted << uri.path.to_s
				redacted << "?[REDACTED]" unless uri.query.nil?
				redacted
			rescue URI::Error
				"[REDACTED]"
			end
		end
	end
end
