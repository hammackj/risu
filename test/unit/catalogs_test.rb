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
require 'tmpdir'

# The plugin ID catalogs kept as data files must load completely, from the
# files the manifests list, and reject anything that is not an ID.
class CatalogsTest < ActiveSupport::TestCase
	Catalogs = Risu::Catalogs

	def write(dir, name, content)
		File.write(File.join(dir, name), content)
		File.join(dir, name)
	end

	test "read_ids reads IDs in order and skips blank and comment lines" do
		Dir.mktmpdir do |dir|
			path = write(dir, "ids.txt", "# header\n\n11110, #HIGH, MS02-045: something, with commas\n  -99983,\n\t\t\n42\n# 7, commented out\n")

			assert_equal [11110, -99983, 42], Catalogs.read_ids(path)
			assert Catalogs.read_ids(path).frozen?
		end
	end

	test "read_ids reports a line that is not an ID with its file and line number" do
		Dir.mktmpdir do |dir|
			path = write(dir, "bad.txt", "11110,\n:plugin_ids => [\n")

			error = assert_raises(Catalogs::Error) { Catalogs.read_ids(path) }
			assert_match(/bad\.txt:2: expected a plugin ID/, error.message)
		end
	end

	test "every Windows patch shard is listed in the manifest" do
		on_disk = Dir.children(Catalogs::WindowsPatches::DIR).select { |f| f.end_with?(".txt") }.sort

		assert_equal on_disk, Catalogs::WindowsPatches::SHARDS.sort
	end

	test "every root cause file is listed in the manifest" do
		on_disk = Dir.children(Catalogs::RootCauses::DIR).select { |f| f.end_with?(".txt") }.sort

		assert_equal on_disk, Catalogs::RootCauses::FILES.values.sort
	end

	test "the Windows patch rollup gets every catalog ID" do
		ids = Catalogs::WindowsPatches.ids

		assert_equal 1508, ids.size
		assert_equal ids.size, ids.uniq.size
		assert_equal 11110, ids.first
		assert_equal 152102, ids.last
		assert_equal ids, Risu::Parsers::Nessus::PostProcess::MicrosoftWindowsPatches.new.info[:plugin_ids]
	end

	test "the root cause mapper gets every catalog mapping" do
		mapping = Catalogs::RootCauses.mapping

		assert_equal 483, mapping.size
		assert_equal({ "Vendor Patch" => 328, "Vendor Support" => 47, "Configuration" => 108 }, mapping.values.tally)
		assert_equal "Vendor Patch", mapping[22194]
		assert_equal "Vendor Patch", mapping[-99983]
		assert_equal "Configuration", mapping[121008]
		assert_equal mapping, Risu::Parsers::Nessus::PostProcess::RootCauses.new.instance_variable_get(:@plugins_to_cause)
	end

	test "a plugin listed under two root causes is an error" do
		Dir.mktmpdir do |dir|
			write(dir, "a.txt", "1,\n2,\n")
			write(dir, "b.txt", "2,\n")

			error = assert_raises(Catalogs::Error) { Catalogs::RootCauses.build(dir, "A" => "a.txt", "B" => "b.txt") }
			assert_match(/plugin 2 is listed under both "A" and "B"/, error.message)
		end
	end

	test "the gem packages the catalog files" do
		files = Gem::Specification.load(File.expand_path("../../risu.gemspec", __dir__)).files

		Catalogs::WindowsPatches::SHARDS.each { |shard| assert_includes files, "lib/risu/data/catalogs/windows_patches/#{shard}" }
		Catalogs::RootCauses::FILES.each_value { |file| assert_includes files, "lib/risu/data/catalogs/root_causes/#{file}" }
	end
end
