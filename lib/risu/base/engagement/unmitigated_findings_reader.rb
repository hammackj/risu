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

			# Reads the unmitigated findings CSV from risu_db_diff
			# (shared_items_global.csv): findings still present since the previous
			# scan, one row per host and finding.
			#
			# The CSV columns are: host,mac,plugin_name,severity,unpatch_since
			class UnmitigatedFindingsReader
				# Severity labels by numeric severity
				SEVERITY_LABELS = { 4 => "Critical", 3 => "High", 2 => "Medium", 1 => "Low" }.freeze

				# Severity used when the config does not set one
				DEFAULT_MIN_SEVERITY = 3

				# @param path [String, nil] the CSV file; nil or a missing file reads
				#   as no findings
				# @param min_severity [Integer, String, nil] the lowest severity to
				#   include, DEFAULT_MIN_SEVERITY when nil
				def initialize(path:, min_severity: nil)
					@path = path
					@min_severity = (min_severity || DEFAULT_MIN_SEVERITY).to_i
				end

				# Groups the findings by plugin name and ranks them by worst severity,
				# then by the number of affected hosts.
				#
				# @param limit [Integer] the most findings to return
				# @return [Array<Hash>] each with :finding, :severity (label),
				#   :host_count, :hosts, :since and :sort_sev (numeric severity)
				def call(limit: 10)
					return [] if @path.nil? || !File.exist?(@path)

					rows.group_by { |row| row[:finding] }.map do |finding, instances|
						worst = instances.max_by { |row| row[:severity] }
						hosts = instances.map { |row| row[:host] }.uniq

						{
							finding: finding,
							severity: worst[:severity_label],
							host_count: hosts.size,
							hosts: hosts,
							since: worst[:since],
							sort_sev: worst[:severity]
						}
					end.sort_by { |f| [-f[:sort_sev], -f[:host_count]] }.first(limit)
				end

				# @param severity [Integer]
				# @return [String] "Critical", "High", "Medium", "Low" or "Info"
				def self.severity_label(severity)
					SEVERITY_LABELS.fetch(severity, "Info")
				end

				private

				# @return [Array<Hash>] the rows at or above the minimum severity
				def rows
					result = []

					CSV.foreach(@path, headers: true) do |row|
						severity = row["severity"].to_i
						next if severity < @min_severity

						result << {
							host: row["host"],
							mac: row["mac"],
							finding: row["plugin_name"],
							severity: severity,
							severity_label: self.class.severity_label(severity),
							since: row["unpatch_since"] || "unknown"
						}
					end

					result
				end
			end
		end
	end
end
