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
	module Base

		class PostProcessManager
			attr_accessor :registered_postprocesses

			# Creates new instance of PostProcessManager
			#
			# Post processors are only loaded from trusted locations: the ones
			# shipped with risu, the user's ~/.risu/templates directory, and any
			# directories explicitly passed in +extra_paths+. The current working
			# directory is never searched.
			#
			# @param path Path relative to the base_dir of risu
			# @param extra_paths [Array<String>] Additional trusted directories
			#
			# @return New instance of the post process manager with post processors loaded.
			def initialize path, extra_paths = []
				@registered_postprocesses = Array.new
				@postprocesses = Array.new

				base_dir = __FILE__.gsub("risu/base/post_process_manager.rb", "")

				load_postprocesses(base_dir + path)

				# Skip the user's personal dir while testing so the suite stays
				# hermetic and portable. (These requires also pull in any template
				# classes a developer keeps in ~/.risu/templates, which would
				# otherwise leak into the global TemplateBase.possible_templates
				# list and break template tests.)
				unless ENV["RISU_TEST_ENV"]
					user_dir = File.expand_path(USER_TEMPLATES_DIR)
					load_postprocesses(user_dir) if File.directory?(user_dir)
				end

				Array(extra_paths).each do |extra|
					load_postprocesses(File.expand_path(extra))
				end

				sort
			end

			def sort
				@postprocesses.each do |klass|
					k = klass.new
					@registered_postprocesses << k
				end

				@registered_postprocesses.sort! do |a,b|
					a <=> b
				end
			end

			# Loads templates from a specific path
			#
			# @param path Path to templates to load
			def load_postprocesses(path, recursive=true)
				begin

					search_path = "#{path}/**/*.rb" if recursive == true
					search_path = "#{path}/*.rb" if recursive == false

					Dir[search_path].each do |x|
						begin
							require x
						rescue => e
							#STDERR.puts e.inspect
							#STDERR.puts e.backtrace
							next
						end
					end

				  PostProcessBase.possible_postprocesses.each do |p|
				    if validate(p) ==  true
				      @postprocesses << p if @postprocesses.include?(p) == false
				    end
				  end
				rescue => e
					STDERR.puts "[!] Invalid post processing path"
					STDERR.puts e.inspect
  					STDERR.puts e.backtrace
				end
			end

			# Validates that a template is a valid template
			#
			# @TODO look at refactoring this to valid?(template)
			#
			# @param template The template to validate
			#
			# @return [Boolean] If the template is valid
			def validate template
				t = template.new

				return false if t.nil?
				return t.instance_variable_defined?("@info")
			end

			# Displays a list of all the templates to STDOUT
			def display_postprocesses
				puts "Available Post Processing"
			  @registered_postprocesses.each do |p|
			      if !p.info[:plugin_id].nil?
			      	puts "\t#{p.info[:description]} (#{p.info[:plugin_id]})\n"
			      else
			      	puts "\t#{p.info[:description]}"
			      end
			    end
			end
		end
	end
end
