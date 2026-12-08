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

	# Plugin ID lists that post-processors use, kept as plain text files under
	# lib/risu/data/catalogs so that the processor classes stay small.
	#
	# Each catalog file holds one Nessus plugin ID per line, optionally
	# followed by a comma and a comment. Blank lines and lines starting with #
	# are ignored. Any other line is an error, reported with its file and
	# line number. The files are read once, the first time they are needed.
	#
	# To add a plugin, add a line to the appropriate file. To add a file, list
	# it in the module's manifest (SHARDS or FILES) as well; the tests fail
	# for a file that is not listed.
	module Catalogs
		# Directory holding the catalog files
		DATA_DIR = File.expand_path("data/catalogs", __dir__).freeze

		# A catalog file that cannot be read as a list of plugin IDs
		class Error < StandardError; end

		ENTRY = /\A(-?\d+)\s*(?:,.*)?\z/

		# Reads the plugin IDs of a catalog file, in file order.
		#
		# @param path [String] the catalog file
		# @return [Array<Integer>] the IDs, frozen
		# @raise [Error] if a line is neither blank, a comment nor an entry
		def self.read_ids(path)
			ids = []

			File.foreach(path, :encoding => "UTF-8").with_index(1) do |line, number|
				line = line.strip
				next if line.empty? || line.start_with?("#")

				match = ENTRY.match(line)
				raise Error, "#{path}:#{number}: expected a plugin ID, got #{line.inspect}" if match.nil?

				ids << Integer(match[1], 10)
			end

			ids.freeze
		end

		# The plugins the Microsoft Windows patch rollup
		# (MicrosoftWindowsPatches) merges into one finding.
		module WindowsPatches
			DIR = File.join(DATA_DIR, "windows_patches").freeze

			# The shard files, read in this order
			SHARDS = %w[
				bulletins_2002_2012.txt
				bulletins_2012_2016.txt
				updates_2016_2020.txt
				updates_2020_later.txt
			].freeze

			# @return [Array<Integer>] the plugin IDs of every shard, in order
			def self.ids
				@ids ||= SHARDS.flat_map { |shard| Catalogs.read_ids(File.join(DIR, shard)) }.freeze
			end
		end

		# The root cause the RootCauses post-processor assigns to each plugin.
		module RootCauses
			DIR = File.join(DATA_DIR, "root_causes").freeze

			# Root cause => file listing its plugins
			FILES = {
				"Vendor Patch" => "vendor_patch.txt",
				"Vendor Support" => "vendor_support.txt",
				"Configuration" => "configuration.txt"
			}.freeze

			# @return [Hash{Integer => String}] plugin ID => root cause, frozen
			# @raise [Error] if a plugin is listed under more than one root cause
			def self.mapping
				@mapping ||= build(DIR, FILES)
			end

			# Reads root cause files into one mapping.
			#
			# @param dir [String] directory holding the files
			# @param files [Hash{String => String}] root cause => file name
			# @return [Hash{Integer => String}] plugin ID => root cause, frozen
			# @raise [Error] if a plugin is listed under more than one root cause
			def self.build(dir, files)
				files.each_with_object({}) do |(cause, file), mapping|
					Catalogs.read_ids(File.join(dir, file)).each do |id|
						if mapping.key?(id) && mapping[id] != cause
							raise Error, "plugin #{id} is listed under both #{mapping[id].inspect} and #{cause.inspect}"
						end

						mapping[id] = cause
					end
				end.freeze
			end
		end
	end
end
