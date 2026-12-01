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

base = __FILE__
$:.unshift(File.join(File.dirname(base), 'lib'))

#require 'risu/version'

require './lib/risu/version'

Gem::Specification.new do |s|
	s.name = Risu::APP_NAME
	s.version = Risu::VERSION
	s.homepage = Risu::HOME_PAGE
	s.authors = Risu::AUTHORS
	s.email = Risu::EMAIL

	s.summary = Risu::APP_NAME
	s.description = "#{Risu::APP_NAME} is a Nessus .nessus XML parser and report generation tool"
	s.license = "MIT"

	# Explicit list so untracked local files (Gemfile.lock, notes, etc.) never end up in the gem
	s.files	= Dir['lib/**/*'] + %w[LICENSE README.markdown CODE_OF_CONDUCT.markdown CONTRIBUTING.md Gemfile Rakefile risu.gemspec]
	s.bindir = "bin"
	s.executables = "#{Risu::APP_NAME}"
	s.require_paths = ["lib"]
	s.extra_rdoc_files = ["README.markdown", "LICENSE", "docs/NEWS.markdown"]


	s.add_runtime_dependency 'activerecord', '~> 8.1'
	s.add_runtime_dependency 'activesupport', '~> 8.1'
	s.add_runtime_dependency 'prawn', '~> 2.4'
	s.add_runtime_dependency 'prawn-table', '~> 0.2', '>= 0.2.2'
	s.add_runtime_dependency 'gruff', '~> 0.29'
	s.add_runtime_dependency 'rmagick', '~> 5.5'
	s.add_runtime_dependency 'sqlite3', '~> 2.10', '>= 2.10.2'
	s.add_runtime_dependency 'nokogiri', '~> 1.16'
	s.add_runtime_dependency 'concurrent-ruby', '~> 1.3'
	s.add_runtime_dependency 'matrix', '~> 0.4'
	s.add_runtime_dependency 'mutex_m'
	s.add_runtime_dependency 'drb'
	s.add_runtime_dependency 'irb'
	s.add_runtime_dependency 'csv'

	s.add_development_dependency 'rake', '~> 13.0'
	s.add_development_dependency 'simplecov', '~> 0.15', '>= 0.15'
	s.add_development_dependency 'yard', '~> 0.9', '>= 0.9.20'
	s.add_development_dependency 'minitest', '~> 5.0', '>= 5.9'
	s.add_development_dependency 'test-unit', '~> 3.2', ">= 3.2.4"
end
