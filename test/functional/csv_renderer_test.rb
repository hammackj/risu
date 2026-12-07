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

class CSVRendererTest < ActiveSupport::TestCase

	def setup
		@dir = Dir.mktmpdir('risu_csv_renderer')
		@path = File.join(@dir, 'report.csv')
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	def generate(lines)
		Risu::Renderers::CSVRenderer.generate(@path) do |output|
			lines.each { |line| output.text line }
		end
	end

	test "generating twice to the same path gives identical output" do
		generate(["header", "row"])
		first = File.binread(@path)

		generate(["header", "row"])

		assert_equal "header\nrow\n", first
		assert_equal first, File.binread(@path)
	end

	test "regenerating replaces rows from the previous dataset" do
		generate(["header", "old 1", "old 2"])
		generate(["header", "new"])

		assert_equal "header\nnew\n", File.read(@path)
	end

	test "a failed render keeps the previous report and leaves no temporary file" do
		generate(["header", "row"])

		assert_raises(RuntimeError) do
			Risu::Renderers::CSVRenderer.generate(@path) do |output|
				output.text "partial"
				raise "simulated render failure"
			end
		end

		assert_equal "header\nrow\n", File.read(@path)
		assert_equal ["report.csv"], Dir.children(@dir)
	end

	test "a failed first render does not create the report" do
		assert_raises(RuntimeError) do
			Risu::Renderers::CSVRenderer.generate(@path) { raise "simulated render failure" }
		end

		assert_empty Dir.children(@dir)
	end

	test "the block can call text without a receiver" do
		Risu::Renderers::CSVRenderer.generate(@path) { text "implicit" }

		assert_equal "implicit\n", File.read(@path)
	end
end
