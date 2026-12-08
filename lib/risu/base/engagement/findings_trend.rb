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

			# Counts persistent and new findings between the previous scan and this
			# one, the data behind the findings trend graph.
			#
			# Persistent findings are the rows of the risu_db_diff CSV with a
			# severity of 1 or more. The current total counts this database's
			# original scanner findings above informational, one per plugin and
			# host, including those replaced by a rollup, to match the diff rows.
			# New findings are the difference, never below zero.
			class FindingsTrend
				# @param path [String, nil] the unmitigated findings CSV
				def initialize(path:)
					@path = path
				end

				# @return [Hash, nil] :persistent, :new_findings and :current_total,
				#   or nil when there is no diff file
				def call
					return nil if @path.nil? || !File.exist?(@path)

					persistent = 0
					CSV.foreach(@path, headers: true) do |row|
						persistent += 1 if row["severity"].to_i >= 1
					end

					current_total = Item.with_original_severity([1, 2, 3, 4]).group(:plugin_id, :host_id).count.size

					{
						persistent: persistent,
						new_findings: [current_total - persistent, 0].max,
						current_total: current_total
					}
				end
			end
		end
	end
end
