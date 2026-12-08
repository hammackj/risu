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
		class Host < ActiveRecord::Base
			# Host charts, as PNG data. Each draws statistics that the matching
			# narrative (Narrative) also uses, with Risu::Graphs::PieChart or
			# BarChart.
			module Charts
				# Generates a pie chart showing authenticated vs unauthenticated scan coverage
				#
				# @return [StringIO] Object containing the generated PNG image
				def auth_coverage_graph
					Risu::Graphs::PieChart.new(
						title: "Scan Authentication Coverage",
						series: auth_coverage_graph_data,
						colors: Risu::ALT_GRAPH_COLORS,
						sort: false
					).to_png
				end

				# @deprecated
				#
				# @return [StringIO] Binary image object of the results
				def top_vuln_graph(limit=10)
					series = Item.risks_by_host(limit).to_a.filter_map do |item|
						count = Item.where(:host_id => item.host_id).where(:severity => 4).size
						[Host.find_by(:id => item.host_id).name, count] if count > 0
					end

					Risu::Graphs::BarChart.new(
						title: "Top 10 Hosts with Notable Findings Count",
						series: series,
						colors: Risu::GRAPH_COLORS,
						sort: false,
						marker_count: 1
					).to_png
				end

				# Graphs the percentage of other "non Windows" Operating Systems
				#
				# @deprecated
				# @return [StringIO] Binary image object of the results
				def other_os_graph
					Risu::Graphs::PieChart.new(
						title: "Other Operating Systems Percentage",
						series: other_os_counts.reject { |_label, count| count == 0 },
						colors: Risu::ALT_GRAPH_COLORS,
						sort: false,
						marker_count: 1
					).to_png
				end

				# Graphs the percentage of Windows Operating Systems
				# @deprecated
				#
				# @return [StringIO] Binary image object of the results
				def windows_os_graph
					Risu::Graphs::PieChart.new(
						title: "Windows Operating Systems By Percentage",
						series: windows_server_os_counts,
						colors: Risu::ALT_GRAPH_COLORS
					).to_png
				end

				# Graphs the percentage of Windows Operating Systems
				# @deprecated
				#
				# @return [StringIO] Binary image object of the results
				def windows_client_os_graph
					Risu::Graphs::PieChart.new(
						title: "Windows Client OS By Percentage",
						series: windows_client_os_counts.select { |_label, count| count >= 1 },
						colors: Risu::ALT_GRAPH_COLORS,
						sort: false,
						marker_count: 1
					).to_png
				end
			end

			extend Charts
		end
	end
end
