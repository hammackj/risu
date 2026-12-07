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

# Plugins (templates and post processors) must only be loaded from trusted
# locations, never implicitly from the working directory.
class PluginLoadingTest < ActiveSupport::TestCase

	def setup
		@dir = Dir.mktmpdir('risu_plugin_loading')
		@marker = File.join(@dir, 'executed.marker')

		File.write(File.join(@dir, 'unrelated.rb'), "File.write(#{@marker.inspect}, 'pwned')\n")
	end

	def teardown
		FileUtils.rm_rf(@dir)
	end

	test "--help does not execute ruby files in the working directory" do
		_out, status = run_risu(['--help'], chdir: @dir)

		assert status.success?
		assert_equal false, File.exist?(@marker)
	end

	test "--version does not execute ruby files in the working directory" do
		out, status = run_risu(['--version'], chdir: @dir)

		assert status.success?
		assert_match(/#{Risu::VERSION}/, out)
		assert_equal false, File.exist?(@marker)
	end

	test "--list-templates does not execute ruby files in the working directory" do
		_out, status = run_risu(['--list-templates'], chdir: @dir)

		assert status.success?
		assert_equal false, File.exist?(@marker)
	end

	test "--template-path loads custom templates from an explicitly trusted directory" do
		custom = File.join(@dir, 'custom')
		FileUtils.mkdir_p(custom)
		File.write(File.join(custom, 'my_custom_template.rb'), <<~RUBY)
			module Risu
				module Modules
					class MyCustomTemplate < Risu::Base::TemplateBase
						def initialize
							@template_info = { :name => "my_custom_template", :author => "test", :version => "0.0.1", :renderer => "PDF", :description => "Custom test template" }
						end

						def render(output)
						end
					end
				end
			end
		RUBY

		out, status = run_risu(['--template-path', custom, '--list-templates'], chdir: @dir)

		assert status.success?, out
		assert_match(/my_custom_template - Custom test template/, out)
		assert_equal false, File.exist?(@marker)
	end

	test "templates in ~/.risu/templates are still loaded" do
		home = File.join(@dir, 'home')
		user_templates = File.join(home, '.risu', 'templates')
		FileUtils.mkdir_p(user_templates)
		File.write(File.join(user_templates, 'home_template.rb'), <<~RUBY)
			module Risu
				module Modules
					class HomeTemplate < Risu::Base::TemplateBase
						def initialize
							@template_info = { :name => "home_template", :author => "test", :version => "0.0.1", :renderer => "PDF", :description => "Home test template" }
						end

						def render(output)
						end
					end
				end
			end
		RUBY

		out, status = run_risu(['--list-templates'], chdir: @dir, home: home)

		assert status.success?, out
		assert_match(/home_template - Home test template/, out)
	end
end
