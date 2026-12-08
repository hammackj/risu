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

module Risu
	module Base
		module Engagement

			# Reads a phishing campaign results CSV with the columns
			# name,ip,email,status.
			class PhishingResultsReader
				# @param path [String, nil] the CSV file; nil or a missing file reads
				#   as no results
				def initialize(path:)
					@path = path
				end

				# @return [Array<Array<String>>] [name, ip, email, status] per row,
				#   ready for a Prawn table
				def call
					return [] if @path.nil? || !File.exist?(@path)

					CSV.foreach(@path, headers: true).map do |row|
						[row["name"], row["ip"], row["email"], row["status"]]
					end
				end
			end
		end
	end
end
