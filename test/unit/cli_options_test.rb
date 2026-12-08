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

# Options.parse turns the command line into options and files, and raises
# Halt for switches that end the run.
class CliOptionsTest < ActiveSupport::TestCase
	Options = Risu::CLI::Options

	def halt(argv)
		assert_raises(Options::Halt) { Options.parse(argv) }
	end

	test "switches and files are separated, in order, without changing argv" do
		argv = ["--post-process", "-t", "top_25", "a.nessus", "-o", "out.pdf", "--template-path", "one", "--template-path", "two", "-d", "b.nessus"]
		options, files = Options.parse(argv)

		assert_equal ["a.nessus", "b.nessus"], files
		assert_equal true, options[:post_process]
		assert_equal "top_25", options[:template]
		assert_equal "out.pdf", options[:output_file]
		assert_equal ["one", "two"], options[:template_paths]
		assert_equal true, options[:debug]
		assert_equal 12, argv.size
	end

	test "defaults apply when a switch is not given" do
		options, files = Options.parse(["a.nessus"])

		assert_equal({ :debug => false, :list_templates => false, :post_process => false, :template_paths => [] }, options)
		assert_equal ["a.nessus"], files
	end

	test "each parse starts from fresh template paths" do
		Options.parse(["--template-path", "one", "x"])
		options, = Options.parse(["x"])

		assert_equal [], options[:template_paths]
	end

	test "database and listing switches" do
		options, = Options.parse(["--test-connection", "--create-tables", "--drop-tables", "--console", "--list-templates", "--list-post-process"])

		assert_equal true, options[:test_connection]
		assert_equal true, options[:create_tables]
		assert_equal true, options[:drop_tables]
		assert_equal true, options[:console]
		assert_equal true, options[:list_templates]
		assert_equal true, options[:list_postprocesses]
	end

	test "no arguments prints the usage and exits 0" do
		h = halt([])

		assert_equal 0, h.status
		assert_match(/Usage: risu \[options\] \[files_to_parse\]/, h.lines.first)
		refute h.error?
	end

	test "--version and --help print and exit 0" do
		assert_match(/\Arisu: #{Regexp.escape(Risu::VERSION)}\nRuby Version: /, halt(["-v"]).lines.first)
		assert_match(/--create-config-file/, halt(["-?"]).lines.first)
		assert_equal 0, halt(["--help"]).status
	end

	test "an invalid option is an error with the usage" do
		h = halt(["--bogus"])

		assert_equal 1, h.status
		assert h.error?
		assert_equal "[!] invalid option: --bogus", h.lines.first
		assert_match(/Usage:/, h.lines.last)
		assert_equal "[!] missing argument: -o", halt(["-o"]).lines.first
	end

	test "--config-file must name a file that exists" do
		Dir.mktmpdir do |dir|
			h = halt(["--config-file", File.join(dir, "missing.cfg")])
			assert_equal ["[!] Specified config file does not exist. Please specify a file that exists."], h.lines
			assert_equal 1, h.status

			path = File.join(dir, "risu.cfg")
			File.write(path, "")
			options, = Options.parse(["--config-file", path, "--test-connection"])
			assert_equal path, options[:config_file]
		end
	end

	test "--create-config-file asks for the file to be created, unless it exists" do
		Dir.mktmpdir do |dir|
			path = File.join(dir, "new.cfg")
			h = halt(["--create-config-file", path])
			assert_equal path, h.create_config_file
			assert_equal 0, h.status
			assert_equal Risu::CONFIG_FILE, halt(["--create-config-file"]).create_config_file unless File.exist?(Risu::CONFIG_FILE)

			File.write(path, "")
			h = halt(["--create-config-file", path])
			assert_nil h.create_config_file
			assert_equal 1, h.status
			assert_match(/already exists/, h.lines.first)
		end
	end
end
