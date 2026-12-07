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


require 'csv'
require 'tempfile'

module Risu
	module Renderers

		# Renders CSV reports.
		#
		# A report is written to a temporary file next to the destination and
		# moved over it only when rendering succeeds, so regenerating a report
		# replaces the previous one instead of appending to it, and a failed
		# render leaves the previous report in place.
		class CSVRenderer

			# Renders a CSV report to +output_file+
			#
			# @param output_file [String] destination path
			# @yield the block is evaluated in the renderer, which is also passed
			#   to it, and writes records with #row (or raw lines with #text)
			#
			# @return [CSVRenderer]
			def self.generate output_file, &block
				new(output_file, &block)
			end

			# @param output_file [String] destination path
			def initialize output_file, &block
				@output_file = output_file

				dir = File.dirname(File.expand_path(output_file))
				tmp = Tempfile.create([".#{File.basename(output_file)}.", ".tmp"], dir)

				begin
					@io = tmp
					instance_exec(self, &block)
					@io.flush
					@io.fsync
					@io.close

					# Tempfile creates the file 0600, give the report the usual
					# permissions for a newly created file.
					File.chmod(0666 & ~File.umask, tmp.path)
					File.rename(tmp.path, output_file)
				rescue Exception
					@io.close unless @io.closed?
					File.unlink(tmp.path) if File.exist?(tmp.path)
					raise
				ensure
					@io = nil
				end
			end

			# Characters that make a spreadsheet treat a cell as a formula (or, for
			# tab and carriage return, can hide one), per the OWASP CSV injection
			# guidance.
			FORMULA_PREFIXES = ["=", "+", "-", "@", "\t", "\r"].freeze

			# Prepares a value for a spreadsheet: text that starts with a formula
			# character is prefixed with an apostrophe so it is shown as text
			# rather than evaluated. Numbers are left as numbers and nil becomes
			# an empty cell.
			#
			# This protects the CSV as opened by a spreadsheet; it cannot protect
			# data that is later re-saved in another format and reopened.
			#
			# @param value [Object]
			#
			# @return [String, Numeric, nil]
			def self.spreadsheet_safe value
				return value if value.nil? || value.is_a?(Numeric)

				value = value.to_s
				value.start_with?(*FORMULA_PREFIXES) ? "'#{value}" : value
			end

			# Writes one record. Fields are quoted as needed by Ruby's CSV library
			# (commas, quotes and line breaks are preserved) and made
			# spreadsheet safe, see .spreadsheet_safe.
			#
			# @param fields [Array] the record's values
			def row fields
				@io.write(CSV.generate_line(fields.map { |field| CSVRenderer.spreadsheet_safe(field) }))
			end

			# Writes a raw line to the report. The text is written as is: callers
			# are responsible for quoting, see #row for writing fields.
			#
			# @param text [String] the line, without a trailing newline
			def text text, *args
				@io.write(text.to_s + "\n")
			end
		end
	end
end
