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

		# The risu command: runs the switches and imports, post-processes and
		# reports in that order, and decides what is printed and the exit
		# status.
		#
		# The pieces it uses live in their own files:
		# Configuration (risu.cfg), Options (command line switches) and
		# Database (connect, migrate, test). The methods below that delegate to
		# them are kept for library callers and tests.
		class Application
			include Risu::Base
			attr_accessor :database

			# Initializes a CLI Application
			def initialize
				@options = Options::DEFAULTS.merge(:template_paths => [])
				@database = {}
				@report = {}
				@blacklist = {}
				@files = []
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

			# Creates a blank configuration file, see Configuration.create.
			#
			# @param file Path to configuration file
			def create_config(file=CONFIG_FILE)
				Configuration.create(file)
			end

			# @see Configuration::LOGGABLE_DATABASE_KEYS
			LOGGABLE_DATABASE_KEYS = Configuration::LOGGABLE_DATABASE_KEYS

			# @see Configuration::REPORT_TEXT_FIELDS
			REPORT_TEXT_FIELDS = Configuration::REPORT_TEXT_FIELDS

			# @see Configuration::PERMITTED_CLASSES
			CONFIG_PERMITTED_CLASSES = Configuration::PERMITTED_CLASSES

			# @see Configuration.loggable_database_config
			def self.loggable_database_config database
				Configuration.loggable_database_config(database)
			end

			# @see Configuration.redact_database_url
			def self.redact_database_url url
				Configuration.redact_database_url(url)
			end

			# Loads the configuration file
			#
			# Exits with status 1 if the file is missing, is not valid YAML,
			# uses YAML aliases or object tags, or does not have the expected
			# structure (see Configuration.parse).
			#
			# @param file Path to configuration file, or the YAML itself when
			#   +in_memory_config+ is true
			# @param in_memory_config [Boolean] If the configuration is in memory
			def load_config file=CONFIG_FILE, in_memory_config=false
				config = in_memory_config ? Configuration.parse(file) : Configuration.load(file)
				@database = config.database
				@report = config.report

				puts Configuration.loggable_database_config(@database).inspect if @options[:debug]
			rescue Configuration::MissingFile
				$stderr.puts "[!] Configuration file does not exist!"
				exit(1)
			rescue Psych::Exception, ArgumentError => e
				$stderr.puts "[!] Error loading configuration! - #{e.message}"
				exit(1)
			end

			# Safely parses configuration YAML and checks its structure.
			#
			# @param yaml [String] the configuration YAML
			# @return [Array(Hash, Hash)] the database and report sections
			# @raise (see Configuration.parse)
			def parse_config yaml
				config = Configuration.parse(yaml)
				[config.database, config.report]
			end

			# Creates or drops the risu tables, see Database#migrate.
			#
			# Exits with status 1 if the migration fails.
			#
			# @param direction [Symbol] :up or :down
			# @return [Array(Boolean, String)] [false, message] when no adapter is
			#   configured, otherwise [true, nil]
			def migrate direction
				Database.new(@database).migrate(direction)

				puts "[*] Creating tables" if direction == :up && @options[:debug]
				puts "[*] Dropping tables" if direction == :down

				return true, nil
			rescue Database::InvalidAdapter => e
				return false, e.message
			rescue Database::Error => e
				database_failure(e)
			end

			# Establishes an [ActiveRecord::Base] database connection, see
			# Database#connect.
			#
			# Exits with status 1 if the connection fails.
			#
			# @return [ActiveRecord::ConnectionAdapters::AbstractAdapter,
			#   Array(Boolean, String)] the connection, or [false, message] when
			#   no adapter is configured
			def db_connect
				Database.new(@database).connect
			rescue Database::InvalidAdapter => e
				puts "[!] #{@database['adapter']}" if @options[:debug]
				return false, e.message
			rescue Database::Error => e
				database_failure(e)
			end

			# Tests the database connection
			#
			# @return [Array(Boolean, String)] whether it connected, and the
			#   message to show
			def test_connection?
				begin
					db_connect

					if Database.new(@database).connected?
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

			# Parses the command line options (see Options) and keeps the files
			# to import, which are also left in +argv+.
			#
			# Exits for --version, --help, --create-config-file, no arguments and
			# invalid options.
			#
			# @param argv [Array<String>] the arguments, ARGV by default
			def parse_options argv = ARGV
				options, files = Options.parse(argv)
				@options = @options.merge(options)
				@files = files
				argv.replace(files)
			rescue Options::Halt => halt
				if halt.create_config_file
					create_config(halt.create_config_file)
					exit
				end

				stream = halt.error? ? $stderr : $stdout
				halt.lines.each { |line| stream.puts line }
				exit(halt.status)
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

				@files.each do |file|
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

			private

			# Prints a database error, with its detail under --debug, and exits
			# with status 1.
			#
			# @param error [Database::Error]
			def database_failure error
				$stderr.puts error.message
				$stderr.puts error.debug_detail if @options[:debug] && error.debug_detail
				exit(1)
			end
		end
	end
end
