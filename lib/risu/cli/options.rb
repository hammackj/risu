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

		# The risu command line options.
		#
		# Options.parse returns the options and the files left to import. A
		# switch that ends the run before anything else happens (--version,
		# --help, --create-config-file, no arguments, or an invalid option)
		# raises Halt, which says what to print and the exit status;
		# Application acts on it.
		class Options
			# Values every run starts with
			DEFAULTS = {
				:debug => false,
				:list_templates => false,
				:post_process => false
			}.freeze

			# Ends the run while the options are parsed.
			class Halt < StandardError
				# @return [Array<String>] lines to print
				attr_reader :lines

				# @return [Integer] exit status
				attr_reader :status

				# @return [String, nil] configuration file to create before exiting
				attr_reader :create_config_file

				# @param lines [Array<String>]
				# @param status [Integer]
				# @param create_config_file [String, nil]
				def initialize(lines = [], status: 0, create_config_file: nil)
					@lines = lines
					@status = status
					@create_config_file = create_config_file
					super(lines.join("\n"))
				end

				# @return [Boolean] whether to print on stderr rather than stdout
				def error?
					status != 0
				end
			end

			# Parses the command line.
			#
			# @param argv [Array<String>] the arguments; not changed
			# @return [Array(Hash, Array<String>)] the options and the files to
			#   import, in order
			# @raise [Halt] see the class documentation
			def self.parse(argv)
				options = DEFAULTS.merge(:template_paths => [])
				parser = build(options)

				raise Halt.new([usage(parser)]) if argv.empty?

				begin
					files = parser.parse(argv)
				rescue OptionParser::ParseError => e
					raise Halt.new(["[!] #{e.message}", usage(parser)], status: 1)
				end

				[options, files]
			end

			# The help text, as printed for --help or no arguments.
			#
			# @param parser [OptionParser]
			# @return [String]
			def self.usage(parser)
				parser.to_s + "\n"
			end

			# Defines every switch. The handlers fill in +options+.
			#
			# @param options [Hash]
			# @return [OptionParser]
			def self.build(options)
				OptionParser.new do |opt|
					opt.banner =	"#{APP_NAME} v#{VERSION}\nJacob Hammack\nhttp://www.hammackj.com\n\n"
					opt.banner << "Usage: #{APP_NAME} [options] [files_to_parse]"
					opt.separator('')
					opt.separator("Parse Options")

					opt.on('--post-process', 'Preform post processing on the data') do |option|
						options[:post_process] = option
					end

					opt.separator('')
					opt.separator("Reporting Options")

					opt.on('-t', '--template FILE', 'The filename of the template to use') do |option|
						options[:template] = option
					end

					opt.on('-o', '--output-file FILE', 'The filename to output the generated report to') do |option|
						options[:output_file] = option
					end

					opt.on('--template-path DIR', "Loads custom templates and post processors from DIR (may be repeated). Only use directories you trust; the code in them is executed") do |option|
						options[:template_paths] << option
					end

					opt.on('--list-templates', "Lists all of the templates available to #{APP_NAME}") do |option|
						options[:list_templates] = option
					end

					opt.on('--list-post-process', "Lists all of the post processors available to #{APP_NAME}") do |option|
						options[:list_postprocesses] = option
					end

					opt.separator('')
					opt.separator('Configuration Options')

					opt.on('--config-file FILE', "Loads configuration settings for the specified file. By default #{APP_NAME} loads #{CONFIG_FILE}") do |option|
						unless File.exist?(option)
							raise Halt.new(["[!] Specified config file does not exist. Please specify a file that exists."], status: 1)
						end

						options[:config_file] = option
					end

					opt.on('--create-config-file [FILE]',"Creates a configuration file in the current directory with the specified name, Default is #{CONFIG_FILE}") do |option|
						option ||= CONFIG_FILE

						if File.exist?(option)
							raise Halt.new(["[!] Configuration file already exists; If you wish to over-write this file please delete it."], status: 1)
						end

						raise Halt.new([], create_config_file: option)
					end

					opt.separator('')
					opt.separator('Database Options')

					opt.on('--test-connection','Tests the database connection settings') do |option|
						options[:test_connection] = option
					end

					opt.on('--create-tables',"Creates the tables required for #{APP_NAME}") do |option|
						options[:create_tables] = option
					end

					opt.on('--drop-tables', "Deletes the tables and data from #{APP_NAME}") do |option|
						options[:drop_tables] = option
					end

					opt.separator ''
					opt.separator 'Other Options'

					opt.on_tail('-v', '--version', "Shows application version information") do
						raise Halt.new(["#{APP_NAME}: #{VERSION}\nRuby Version: #{RUBY_VERSION}\nRubygems Version: #{Gem::VERSION}"])
					end

					opt.on('-d','--debug','Enable Debug Mode (More verbose output)') do
						options[:debug] = true
					end

					opt.on('--console', 'Starts an ActiveRecord console into the configured database') do |option|
						options[:console] = option
					end

					opt.on_tail("-?", "--help", "Show this message") do
						raise Halt.new([usage(opt)])
					end
				end
			end
		end
	end
end
