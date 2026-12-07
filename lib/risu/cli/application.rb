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

		# Application class for Risu
		class Application
			include Risu::Base
			attr_accessor :database

			# Initializes a CLI Application
			def initialize
				@options = {}
				@database = {}
				@report = {}
				@blacklist = {}

				@options[:debug] = false
				@options[:list_templates] = false
				@options[:post_process] = false
				@options[:template_paths] = []
			end

			# Lazily builds the template manager so that trusted template
			# directories given on the command line (--template-path) are known
			# before any template code is loaded.
			#
			# @return [Risu::Base::TemplateManager]
			def template_manager
				@template_manager ||= Risu::Base::TemplateManager.new("risu/templates", @options[:template_paths])
			end

			# Lazily builds the post process manager, see #template_manager.
			#
			# @return [Risu::Base::PostProcessManager]
			def postprocess_manager
				@postprocess_manager ||= Risu::Base::PostProcessManager.new("risu/parsers/nessus/postprocess", @options[:template_paths])
			end

			# Creates a blank configuration file
			#
			# @TODO does this need exception handling
			#
			# @param file Path to configuration file
			def create_config(file=CONFIG_FILE)
				# The config can hold database credentials, so restrict it to the owner
				File.open(file, 'w+', 0600) do |f|
					f.write("report:\n")
					f.write("  author: \n")
					f.write("  title: \n")
					f.write("  company: \n")
					f.write("  network: \n")
					f.write("  owner: \n")
					f.write("  location: \n")
					f.write("  classification: \n\n")
					f.write("database:\n")
					f.write("  adapter: \n")
					f.write("  host: \n")
					f.write("  port: \n")
					f.write("  database: \n")
					f.write("  username: \n")
					f.write("  password: \n")
					f.write("  timeout: \n\n")
				end
			end

			# Database settings that are safe to print in debug output.
			LOGGABLE_DATABASE_KEYS = ["adapter", "host", "port", "database", "socket", "encoding", "pool", "timeout"].freeze

			# The database settings as they may be shown in debug output.
			#
			# Only settings known to hold no secrets are shown with their
			# values. A connection URL is shown without its user, password and
			# query string. Any other setting (password, username, SSL keys and
			# so on) is listed by name only.
			#
			# @param database [Hash] the database section of the configuration
			#
			# @return [Hash]
			def self.loggable_database_config database
				shown = database.slice(*LOGGABLE_DATABASE_KEYS)
				shown["url"] = redact_database_url(database["url"]) if database.key?("url")

				hidden = database.keys - shown.keys
				shown["other settings (not shown)"] = hidden.sort unless hidden.empty?

				shown
			end

			# A database URL without credentials or query parameters.
			#
			# @param url [String]
			#
			# @return [String] scheme, host, port and path, or "[REDACTED]" when
			#   the URL cannot be parsed
			def self.redact_database_url url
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

			# Report fields templates print as text. Each defaults to "" when the
			# configuration leaves it out, so templates never get nil.
			REPORT_TEXT_FIELDS = ["author", "title", "company", "classification", "network", "owner", "location"].freeze

			# Classes allowed in a configuration file besides the basic YAML
			# types: unquoted dates (2026-01-01) and timestamps.
			CONFIG_PERMITTED_CLASSES = [Date, Time].freeze

			# Loads the configuration file
			#
			# Exits with status 1 if the file is missing, is not valid YAML,
			# uses YAML aliases or object tags, or does not have the expected
			# structure (see #parse_config).
			#
			# @param file Path to configuration file, or the YAML itself when
			#   +in_memory_config+ is true
			# @param in_memory_config [Boolean] If the configuration is in memory
			def load_config file=CONFIG_FILE, in_memory_config=false
				if File.exist?(file) == true or in_memory_config == true
					begin
						yaml = in_memory_config ? file : File.read(file)
						@database, @report = parse_config(yaml)

						puts Application.loggable_database_config(@database).inspect if @options[:debug]
					rescue Psych::Exception, ArgumentError => e
						$stderr.puts "[!] Error loading configuration! - #{e.message}"
						exit(1)
					end
				else
					$stderr.puts "[!] Configuration file does not exist!"
					exit(1)
				end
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
			# @return [Array(Hash, Hash)] the database and report sections
			# @raise [ArgumentError] if the structure is wrong
			# @raise [Psych::Exception] for invalid YAML or disallowed classes
			def parse_config yaml
				config = YAML.safe_load(yaml, permitted_classes: CONFIG_PERMITTED_CLASSES, aliases: false)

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

				report = REPORT_TEXT_FIELDS.to_h { |field| [field, ""] }.merge(report)

				report = report.transform_values do |value|
					case value
					when nil then ""
					# YAML reads a timestamp without a zone as UTC, keep it in UTC
					when Time then value.utc.strftime("%Y-%m-%d %H:%M:%S UTC")
					when Date, Numeric, true, false then value.to_s
					else value
					end
				end

				[database, report]
			end

			# Initiator for [ActiveRecord] migrations.
			#
			# @param direction [Symbol] :up or :down
			def migrate direction
				begin
					if @database["adapter"].nil?
						return false, "[!] Invalid database adapter, please check your configuration file"
					end

					ActiveRecord::Base.establish_connection(@database)
					require 'risu/base/schema'
					Schema.migrate(direction)

					if direction == :up
						puts "[*] Creating tables" if @options[:debug]
						ver = Version.create
						ver.version = Risu::VERSION
						ver.save
					end

					puts "[*] Dropping tables" if direction == :down


					return true, nil
				rescue ActiveRecord::AdapterNotSpecified, ActiveRecord::AdapterNotFound => e
					$stderr.puts "[!] Database adapter not found, please check your configuration file"
					$stderr.puts "#{e.message}\n #{e.backtrace}" if @options[:debug]
					exit(1)
				rescue => e
					# Includes SQLite3::SQLException, e.g. creating tables that exist
					$stderr.puts "[!] Unable to #{direction == :up ? 'create' : 'drop'} tables: #{e.message}"
					$stderr.puts e.backtrace.join("\n") if @options[:debug]
					exit(1)
				end
			end

			# Establishes an [ActiveRecord::Base] database connection
			# @TODO better comments
			def db_connect
				begin
					if @database["adapter"].nil?
						puts "[!] #{@database['adapter']}" if @options[:debug]

						return false, "[!] Invalid database adapter, please check your configuration file"
					end

					# Keep the adapter's journaling and synchronous settings. Turning
					# them off makes rollback undefined and lets an interrupted import
					# corrupt the assessment database.
					ActiveRecord::Base.establish_connection(@database)
					connection = ActiveRecord::Base.connection

					require 'risu/base/schema'
					Schema.ensure_indexes(connection)

					connection
				rescue ActiveRecord::AdapterNotSpecified, ActiveRecord::AdapterNotFound => e
					$stderr.puts "[!] Database adapter not found, please check your configuration file"
					$stderr.puts "#{e.message}\n #{e.backtrace}" if @options[:debug]
					exit(1)
				rescue ActiveRecord::NoDatabaseError => nde
					$stderr.puts "[!] Database not found. Please check your configuration file"
					$stderr.puts "#{nde.message}\n #{nde.backtrace}" if @options[:debug]
					exit(1)
				#rescue Mysql2::Error => mse
				#	puts "[!] Unable to connect to MySQL. \"#{mse.message}\" Please check your configuration file"
				#	puts "#{mse.message}\n #{mse.backtrace}" if @options[:debug]
				#	exit
				rescue SQLite3::Exception => se
					$stderr.puts "[!] Unable to open database. Please check your configuration file"
					$stderr.puts "#{se.message}\n #{se.backtrace}" if @options[:debug]
					exit(1)
				rescue => e
					$stderr.puts "[!] Exception (#{e.class})! #{e.message}\n #{e.backtrace}"
					exit(1)
				end
			end

			# Tests the database connection
			#
			# @return [Boolean] True on successful, False on failure
			def test_connection?
				begin

					db_connect

					if ActiveRecord::Base.connected? == true
						return true, "[*] Connection Test Successful"
					else
						return false, "[!] Connection Test Failed"
					end
				rescue => e
					puts "[!] Exception! #{e.message}\n #{e.backtrace}"
				end
			end

			# Starts a console and executes anything in a block sent to it
			#
			# @param block Code block to transfer control
			def consolize &block

				yield

				IRB.setup(nil)
				IRB.conf[:USE_READLINE] = true
				IRB.conf[:PROMPT_MODE] = :SIMPLE

				irb = IRB::Irb.new
				IRB.conf[:MAIN_CONTEXT] = irb.context

				irb.context.evaluate("require 'irb/completion'", 0)

				trap("SIGINT") do
					irb.signal_handle
				end
				catch(:IRB_EXIT) do
					irb.eval_input
				end
			end

			# Parses all the command line options
			def parse_options
				begin
					opts = OptionParser.new do |opt|
						opt.banner =	"#{APP_NAME} v#{VERSION}\nJacob Hammack\nhttp://www.hammackj.com\n\n"
						opt.banner << "Usage: #{APP_NAME} [options] [files_to_parse]"
						opt.separator('')
						opt.separator("Parse Options")

						opt.on('--post-process', 'Preform post processing on the data') do |option|
							@options[:post_process] = option
						end

						opt.separator('')
						opt.separator("Reporting Options")

						opt.on('-t', '--template FILE', 'The filename of the template to use') do |option|
							@options[:template] = option
						end

						opt.on('-o', '--output-file FILE', 'The filename to output the generated report to') do |option|
							@options[:output_file] = option
						end

						opt.on('--template-path DIR', "Loads custom templates and post processors from DIR (may be repeated). Only use directories you trust; the code in them is executed") do |option|
							@options[:template_paths] << option
						end

						opt.on('--list-templates', "Lists all of the templates available to #{APP_NAME}") do |option|
							@options[:list_templates] = option
						end

						opt.on('--list-post-process', "Lists all of the post processors available to #{APP_NAME}") do |option|
							@options[:list_postprocesses] = option
						end

						# @TODO THIS NO WORK
						#opt.on('--create-template NAME', "Creates a template file in the ~/.risu/templates directory") do |option|
						#	if File.exists?(option) == true
						#		puts "[!] Template "
						#	end
						#end

						opt.separator('')
						opt.separator('Configuration Options')

						opt.on('--config-file FILE', "Loads configuration settings for the specified file. By default #{APP_NAME} loads #{CONFIG_FILE}") do |option|
							if File.exist?(option) == true
								@options[:config_file] = option
							else
								$stderr.puts "[!] Specified config file does not exist. Please specify a file that exists."
								exit(1)
							end
						end

						opt.on('--create-config-file [FILE]',"Creates a configuration file in the current directory with the specified name, Default is #{CONFIG_FILE}") do |option|
							if option.nil?
								option = CONFIG_FILE
							end

							if File.exist?(option) == true
								$stderr.puts "[!] Configuration file already exists; If you wish to over-write this file please delete it."
								exit(1)
							else
								if option.nil?
									create_config
								else
									create_config option
								end

								exit
							end
						end

						opt.separator('')
						opt.separator('Database Options')

						opt.on('--test-connection','Tests the database connection settings') do |option|
							@options[:test_connection] = option
						end

						opt.on('--create-tables',"Creates the tables required for #{APP_NAME}") do |option|
							@options[:create_tables] = option
						end

						opt.on('--drop-tables', "Deletes the tables and data from #{APP_NAME}") do |option|
							@options[:drop_tables] = option
						end

						opt.separator ''
						opt.separator 'Other Options'

						opt.on_tail('-v', '--version', "Shows application version information") do
							puts "#{APP_NAME}: #{VERSION}\nRuby Version: #{RUBY_VERSION}\nRubygems Version: #{Gem::VERSION}"
							exit
						end

						opt.on('-d','--debug','Enable Debug Mode (More verbose output)') do |option|
							@options[:debug] = true
						end

						opt.on('--console', 'Starts an ActiveRecord console into the configured database') do |option|
							@options[:console] = option
						end

						opt.on_tail("-?", "--help", "Show this message") do
							puts opt.to_s + "\n"
							exit
						end
					end

					if ARGV.any?
						opts.parse!
					else
						puts opts.to_s + "\n"
						exit
					end
				rescue OptionParser::ParseError => e
					$stderr.puts "[!] #{e.message}"
					$stderr.puts opts.to_s + "\n"
					exit(1)
				end
			end

			# Main Application loop, handles all of the command line arguments and
			#parsing of files on the command line
			def run
				parse_options

				if @options[:list_templates]
					template_manager.display_templates
					exit
				end

				if @options[:list_postprocesses]
					postprocess_manager.display_postprocesses
					exit
				end

				if @options[:debug] == true
					puts "[*] Enabling Debug Mode"
				end

				if !@options[:config_file].nil?
					load_config @options[:config_file]
				else
					load_config
				end

				connected, message = db_connect
				if connected == false
					$stderr.puts message
					exit(1)
				end

				if !@options[:console].nil?
					consolize do
						puts Risu::CLI::Banner
						puts "#{APP_NAME} Console v#{VERSION}"
					end
					exit
				end

				if !@options[:test_connection].nil?
					ok, message = test_connection?
					puts message
					exit(ok ? 0 : 1)
				end

				if !@options[:create_tables].nil?
					migrate(:up)
					exit
				end

				if !@options[:drop_tables].nil?
					migrate(:down)
					exit
				end

				generate_report = !@options[:template].nil? && !@options[:output_file].nil?

				# Check the template before importing anything, so a typo does not
				# leave the user waiting for an import that cannot produce a report.
				if generate_report && template_manager.find_template_by_name(@options[:template]).nil?
					$stderr.puts "[!] Template \"#{@options[:template]}\" does not exist. Please check the name"
					exit(1)
				end

				# Import and post-process first so the report reflects the files
				# given on this command line.
				failed_files = []

				ARGV.each do |file|
					begin
						parse_file file

					rescue Risu::Exceptions::InvalidDocument => id
						puts "[!] #{id.message} - #{file}"
						failed_files << file
						next
					rescue ActiveRecord::StatementInvalid
						$stderr.puts "[!] Please run #{Risu::APP_NAME} --create-tables, to create the required database schema!"
						exit(1)
					rescue => e
						$stderr.puts "[!] Error importing #{file}: #{e.class}: #{e.message}"
						$stderr.puts e.backtrace.join("\n") if @options[:debug]
						failed_files << file
						next
					end
				end

				process_post_processing

				unless failed_files.empty?
					$stderr.puts "[!] Failed to import #{failed_files.size} file(s), no data was imported from them: #{failed_files.join(', ')}"
					$stderr.puts "[!] Not generating the #{@options[:template]} report because the import was incomplete" if generate_report
					exit(1)
				end

				if generate_report
					@findings = Report

					@findings.author = @report["author"]
					@findings.title = @report["title"]
					@findings.company = @report["company"]
					@findings.classification = @report["classification"]
					@findings.network = @report["network"]
					@findings.owner = @report["owner"]
					@findings.location = @report["location"]
					@findings.stakeholders = @report["stakeholders"]
					@findings.reviewers = @report["reviewers"]
					@findings.extra = @report

					begin
						template = Templater.new(@options[:template], @findings, @options[:output_file], template_manager)
						template.generate
					rescue StandardError => e
						$stderr.puts "[!] Failed to generate #{@options[:template]} report: #{e.message}"
						exit(1)
					end
				end
			end

			# Preforms PostProcessing on the dataset
			#
			def process_post_processing
				if @options[:post_process] == true

					puts "[*] Preforming Post Processing"

					postprocess_manager.registered_postprocesses.each do |p|
						#p = post.new
						puts "\t[*] Running #{p.info[:description]}"
						p.run()
					end
				end
			end

			# Reports XML elements and host properties the parser did not
			# recognize: a one line summary normally, the full list with --debug.
			#
			# @param new_tags [Array<String>] messages from NessusDocument#new_tags
			def report_new_tags new_tags
				return if new_tags.nil? || new_tags.empty?

				if @options[:debug]
					puts new_tags.join("\n")
				else
					puts "[*] #{new_tags.size} unrecognized XML element(s) or host propert(ies) found, run with --debug to list them"
				end
			end

			# Imports a single file in one transaction.
			#
			# @param file [String] path of the file to import
			#
			# @raise [Risu::Exceptions::InvalidDocument] when the file is missing
			#   or is not a valid .nessus document; any other import error is
			#   raised as is. In both cases nothing from the file is imported.
			def parse_file file
				begin
					puts "[*] Parsing #{file}..."
					tstart = Time.new

					if File.exist?(file) == false
						raise Risu::Exceptions::InvalidDocument, "[!] Document does not exist - #{file}"
					end

					nessus_doc = Risu::Parsers::Nessus::NessusDocument.new file

					# Import each file atomically: a malformed document or a database
					# error part way through leaves the database unchanged.
					ActiveRecord::Base.transaction do
						if nessus_doc.valid? == true
							nessus_doc.parse

							puts "[*] Fixing IP Address field"
							nessus_doc.fix_ips
						else
							raise Risu::Exceptions::InvalidDocument, "[!] Invalid Document - #{file}"
						end
					end

					printf "[*] Finished parsing %s. Parse took %.02f seconds\n", file, Time.now - tstart
					report_new_tags(nessus_doc.new_tags)
				rescue Interrupt
					puts "[!] Parse canceled!"
					exit(1)
				end
			end
		end
	end
end
