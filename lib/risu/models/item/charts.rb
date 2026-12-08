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
	module Models
		class Item < ActiveRecord::Base
			# Finding charts, as PNG data. Each draws statistics from
			# FindingStatistics with Risu::Graphs::PieChart or BarChart.
			module Charts
				# Generates a Graph of all the risks by service
				#
				# @param limit Limits the result to a specific number, default 10
				#
				# @deprecated
				# @return [StringIO] Object containing the generated PNG image
				def risks_by_service_graph(limit=10)
					series = risks_by_service_counts(limit)

					Risu::Graphs::PieChart.new(
						title: sprintf("Top %d Services By Vulnerability", series.size),
						series: series,
						colors: Risu::ALT_GRAPH_COLORS
					).to_png
				end

				# Generates a Graph of all the risks by severity
				#
				# @deprecated
				# @return [StringIO] Object containing the generated PNG image
				def risks_by_severity_graph
					Risu::Graphs::BarChart.new(
						title: "Risks By Severity",
						series: severity_counts,
						colors: Risu::GRAPH_COLORS,
						sort: false,
						marker_count: 1
					).to_png
				end

				# Generates a Graph of all the STIG findings by category
				#
				# @deprecated
				# @return [StringIO] Object containing the generated PNG image
				def stigs_severity_graph
					Risu::Graphs::BarChart.new(
						title: "Stigs By Severity",
						series: stig_severity_counts,
						colors: Risu::GRAPH_COLORS,
						sort: false,
						marker_count: 1
					).to_png
				end

				# Generates a pie chart showing exploitable vs non-exploitable findings
				#
				# @return [StringIO] Object containing the generated PNG image
				def exploitability_graph
					counts = exploitability_counts
					series = []
					series << ["Exploitable (#{counts[:exploitable]})", counts[:exploitable]] if counts[:exploitable] > 0
					series << ["Not Exploitable (#{counts[:not_exploitable]})", counts[:not_exploitable]] if counts[:not_exploitable] > 0

					Risu::Graphs::PieChart.new(
						title: "Exploitability Breakdown",
						series: series,
						colors: Risu::GRAPH_COLORS,
						sort: false
					).to_png
				end

				# Generates a bar chart showing findings by age bracket
				#
				# @return [StringIO] Object containing the generated PNG image
				def findings_by_age_graph
					Risu::Graphs::BarChart.new(
						title: "Findings by Patch Age",
						series: findings_by_age_counts,
						colors: Risu::ALT_GRAPH_COLORS,
						sort: false,
						marker_count: 1
					).to_png
				end

				# Generates a bar chart showing top 10 hosts by finding count
				#
				# @return [StringIO] Object containing the generated PNG image
				def top_hosts_by_finding_count_graph(limit=10)
					Risu::Graphs::BarChart.new(
						title: "Top #{limit} Hosts by Finding Count",
						series: top_hosts_by_finding_count(limit),
						colors: Risu::GRAPH_COLORS,
						sort: false,
						marker_count: 1
					).to_png
				end
			end

			extend Charts
		end
	end
end
