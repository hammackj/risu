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

		# A Gruff chart drawn from a series of labels and values, as PNG data.
		# PieChart and BarChart choose the Gruff chart type.
		class Chart
			# @param title [String]
			# @param series [Enumerable<Array(String, Numeric)>] label and value of
			#   each slice or bar, in order; a Hash works too
			# @param colors [Array<String>] the theme colors, Risu::GRAPH_COLORS or
			#   Risu::ALT_GRAPH_COLORS
			# @param sort [Boolean, nil] Gruff's sort setting; nil leaves Gruff's
			#   default
			# @param marker_count [Integer, nil] Gruff's marker count; nil leaves
			#   Gruff's default
			def initialize(title:, series:, colors:, sort: nil, marker_count: nil)
				@title = title
				@series = series.to_a
				@colors = colors
				@sort = sort
				@marker_count = marker_count
			end

			# @return [Array<Array(String, Numeric)>] the series as given
			attr_reader :series

			# @return [StringIO] the chart as PNG data
			def to_png
				g = gruff_class.new(Risu::GRAPH_WIDTH)
				g.title = @title
				g.sort = @sort unless @sort.nil?
				g.marker_count = @marker_count unless @marker_count.nil?
				g.theme = {
					:colors => @colors,
					:background_colors => %w(white white)
				}

				@series.each { |label, value| g.data(label, value) }

				image = g.to_image
				image.format = 'png'
				StringIO.new(image.to_blob)
			end

			private

			# @return [Class] the Gruff chart class
			def gruff_class
				raise NotImplementedError, "#{self.class} must define gruff_class"
			end
		end

		# A pie chart, see Chart
		class PieChart < Chart
			private

			def gruff_class
				Gruff::Pie
			end
		end

		# A bar chart, see Chart
		class BarChart < Chart
			private

			def gruff_class
				Gruff::Bar
			end
		end
	end
end
