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


$LOAD_PATH.unshift File.expand_path("../lib", __FILE__)

require "risu"
require 'rake'
require 'rake/testtask'
require 'digest/sha2'

# Release process. master is protected, so a release goes through a PR and
# nothing is pushed to master directly:
#
#   1. On a branch from master, bump VERSION in lib/risu/version.rb, add a
#      "# X.Y.Z" section to docs/NEWS.markdown, and commit.
#   2. rake release:prepare   runs the tests, builds the gem and commits its
#                             checksums to checksum/.
#   3. Push the branch, open a PR and merge it once CI passes.
#   4. rake release:publish   on an up to date master: rebuilds the gem, checks
#                             it against the committed checksums, tags and
#                             pushes vX.Y.Z (the Release workflow then creates
#                             the GitHub release) and pushes the gem to RubyGems.
#
# Gem builds are reproducible (RubyGems 3.6+), so the gem built on master is
# byte for byte the one whose checksums were reviewed in the PR.
module RisuRelease
	extend Rake::FileUtilsExt
	module_function

	def version
		Risu::VERSION
	end

	def tag
		"v#{version}"
	end

	def gem_file
		"#{Risu::APP_NAME}-#{version}.gem"
	end

	# @return [Hash{String => Class}] checksum file path => digest
	def checksum_files
		{
			"checksum/#{gem_file}.sha256" => Digest::SHA256,
			"checksum/#{gem_file}.sha512" => Digest::SHA512
		}
	end

	# Output of a git command, stripped. Aborts when the command fails.
	def git(*args)
		out = IO.popen(["git", *args], err: File::NULL, &:read)
		abort "[!] git #{args.join(' ')} failed" unless $?.success?
		out.strip
	end

	def git_ok?(*args)
		system("git", *args, out: File::NULL, err: File::NULL)
	end

	def branch
		git("rev-parse", "--abbrev-ref", "HEAD")
	end

	def require_clean_tree!
		abort "[!] The working tree has uncommitted changes; commit or stash them first." unless git("status", "--porcelain").empty?
	end

	def require_untagged!
		abort "[!] Tag #{tag} already exists locally." if git_ok?("rev-parse", "-q", "--verify", "refs/tags/#{tag}")
		abort "[!] Tag #{tag} already exists on origin." unless git("ls-remote", "--tags", "origin", "refs/tags/#{tag}").empty?
	end

	def require_release_notes!
		news = File.read("docs/NEWS.markdown")
		abort "[!] docs/NEWS.markdown has no \"# #{version}\" section." unless news.match?(/^# #{Regexp.escape(version)}\b/)
	end

	def build_gem!
		File.delete(gem_file) if File.exist?(gem_file)
		sh "gem", "build", "#{Risu::APP_NAME}.gemspec", "--output", gem_file
	end

	def write_checksums!
		abort "[!] #{gem_file} has not been built; run rake build." unless File.exist?(gem_file)

		data = File.binread(gem_file)
		checksum_files.each { |path, digest| File.write(path, digest.hexdigest(data)) }
	end

	# Aborts unless the built gem matches the committed checksums.
	def verify_checksums!
		data = File.binread(gem_file)

		checksum_files.each do |path, digest|
			abort "[!] #{path} is missing; run rake release:prepare on the release branch." unless File.exist?(path)

			expected = File.read(path).split.first
			actual = digest.hexdigest(data)

			unless expected == actual
				abort "[!] #{gem_file} does not match #{path}\n    expected #{expected}\n    got      #{actual}"
			end
		end

		puts "[*] #{gem_file} matches the committed checksums"
	end
end

desc "Build the gem"
task :build do
	RisuRelease.build_gem!
end

desc "Write the checksum/ files for the built gem"
task :checksum do
	RisuRelease.write_checksums!
end

desc "Explain the release process (see release:prepare and release:publish)"
task :release do
	abort <<~TEXT
		Releases go through a PR because master is protected:
		  1. On a branch, bump VERSION in lib/risu/version.rb, add a "# X.Y.Z"
		     section to docs/NEWS.markdown, and commit.
		  2. rake release:prepare   tests, builds the gem, commits its checksums
		  3. Push the branch, open a PR, and merge it once CI passes.
		  4. rake release:publish   on master: verifies, tags, pushes the tag and the gem
	TEXT
end

namespace :release do
	desc "On a release branch: run the tests, build the gem and commit its checksums"
	task :prepare do
		r = RisuRelease

		abort "[!] Run this on a release branch, not #{r.branch}." if ["master", "HEAD"].include?(r.branch)
		r.require_clean_tree!
		r.require_untagged!
		r.require_release_notes!

		Rake::Task[:test_sqlite].invoke
		r.build_gem!
		r.write_checksums!

		sh "git", "add", *r.checksum_files.keys

		if r.git_ok?("diff", "--cached", "--quiet")
			puts "[*] The checksums for #{r.gem_file} are already committed."
		else
			sh "git", "commit", "-q", "-m", "Add #{r.gem_file} checksums"
		end

		puts <<~TEXT

			[*] Built #{r.gem_file} and committed its checksums.
			    Next: push #{r.branch}, open a PR against master, merge it once CI
			    passes, then run rake release:publish on master.
		TEXT
	end

	desc "On master after the release PR is merged: verify the gem, tag it, push the tag and the gem"
	task :publish do
		r = RisuRelease

		abort "[!] Run this on master, not #{r.branch}." unless r.branch == "master"
		r.require_clean_tree!

		sh "git", "fetch", "-q", "origin", "master"
		unless r.git("rev-parse", "HEAD") == r.git("rev-parse", "origin/master")
			abort "[!] Local master is not the same as origin/master; pull first."
		end

		r.require_untagged!
		r.require_release_notes!

		r.build_gem!
		r.verify_checksums!

		sh "git", "tag", "-a", r.tag, "-m", "version #{r.version}"
		sh "git", "push", "-q", "origin", r.tag
		puts "[*] Pushed #{r.tag}; the Release workflow will create the GitHub release."

		sh "gem", "push", r.gem_file
		puts "[*] Released #{Risu::APP_NAME} #{r.version}."
	end
end

task :clean do
	system "rm *.gem"
	system "rm *.db"
	system "rm *.cfg"
	system "rm *.pdf"
	system "rm -rf coverage"
end

task :test_sqlite do
	ENV['RISU_TEST_ENV'] = "sqlite"
	Rake::Task['run_tests'].invoke
end

task :test_mysql do
	ENV['RISU_TEST_ENV'] = "mysql"
	Rake::Task['run_tests'].invoke
end

Rake::TestTask.new("run_tests") do |t|
	t.libs << "test"
	t.pattern = 'test/**/*_test.rb'
	t.verbose = true
end

task :default => [:test_sqlite]
