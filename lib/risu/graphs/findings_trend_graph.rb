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
	module Graphs

		# Bar chart of persistent and new findings since the previous scan.
		class FindingsTrendGraph
			# @param persistent [Integer]
			# @param new_findings [Integer]
			def initialize(persistent:, new_findings:)
				@persistent = persistent
				@new_findings = new_findings
			end

			# Builds a graph from Risu::Base::Engagement::FindingsTrend counts.
			#
			# @param counts [Hash] with :persistent and :new_findings
			# @return [FindingsTrendGraph]
			def self.from_counts(counts)
				new(persistent: counts[:persistent], new_findings: counts[:new_findings])
			end

			# @return [StringIO] the chart as PNG data
			def to_png
				g = Gruff::Bar.new(Risu::GRAPH_WIDTH)
				g.title = "Findings Trend"
				g.sort = false
				g.marker_count = 1
				g.theme = {
					:colors => Risu::GRAPH_COLORS,
					:background_colors => %w(white white)
				}

				g.data("Persistent (#{@persistent})", @persistent)
				g.data("New (#{@new_findings})", @new_findings)

				image = g.to_image
				image.format = 'png'
				StringIO.new(image.to_blob)
			end
		end
	end
end
