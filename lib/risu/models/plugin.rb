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

		# Plugin Model
		#
		class Plugin < ActiveRecord::Base
			has_many :items
			belongs_to :family
			has_many :references
			has_many :individual_plugin_selections

			# Exploit framework flag columns and the framework each one names.
			#
			# The columns are strings for compatibility with existing databases.
			# Values are stored as "true" or "false" (nil when the scan did not
			# say); read them with #exploit_framework?, #exploit_frameworks or the
			# generated predicates such as #exploit_framework_metasploit?, never
			# by truthiness, since the string "false" is truthy. Databases written
			# by older versions may contain "t" / "f", which are read correctly.
			EXPLOIT_FRAMEWORKS = {
				:exploit_framework_metasploit => "Metasploit",
				:exploit_framework_core => "Core Impact",
				:exploit_framework_canvas => "CANVAS",
				:exploit_framework_exploithub => "ExploitHub",
				:exploit_framework_d2_elliot => "D2 Elliot"
			}.freeze

			# Stored values that mean a framework flag is set.
			TRUE_FLAG_VALUES = ["true", "t", "1", "yes", "y"].freeze

			# Interprets a stored flag value.
			#
			# @param value [String, Boolean, nil]
			#
			# @return [Boolean] true only for a value that means true
			def self.flag_true? value
				value == true || TRUE_FLAG_VALUES.include?(value.to_s.strip.downcase)
			end

			# The canonical stored form of a flag value.
			#
			# @param value [String, Boolean, nil]
			#
			# @return [String, nil] "true", "false", or nil for nil / blank
			def self.normalize_flag value
				return nil if value.nil? || value.to_s.strip.empty?

				flag_true?(value) ? "true" : "false"
			end

			# Plugins whose +attribute+ flag is set, including legacy spellings.
			#
			# @param attribute [Symbol] one of EXPLOIT_FRAMEWORKS' keys
			#
			# @return [ActiveRecord::Relation]
			def self.with_exploit_framework attribute
				raise ArgumentError, "unknown exploit framework flag #{attribute}" unless EXPLOIT_FRAMEWORKS.key?(attribute.to_sym)

				where("LOWER(TRIM(plugins.#{attribute})) IN (?)", TRUE_FLAG_VALUES)
			end

			EXPLOIT_FRAMEWORKS.each_key do |attribute|
				define_method("#{attribute}=") do |value|
					write_attribute(attribute, Plugin.normalize_flag(value))
				end

				define_method("#{attribute}?") do
					Plugin.flag_true?(read_attribute(attribute))
				end
			end

			# Whether the plugin's +attribute+ exploit framework flag is set.
			#
			# @param attribute [Symbol] one of EXPLOIT_FRAMEWORKS' keys
			#
			# @return [Boolean]
			def exploit_framework? attribute
				Plugin.flag_true?(read_attribute(attribute))
			end

			# Names of the exploit frameworks flagged for this plugin.
			#
			# @return [Array<String>] in EXPLOIT_FRAMEWORKS order
			def exploit_frameworks
				EXPLOIT_FRAMEWORKS.filter_map { |attribute, name| name if exploit_framework?(attribute) }
			end

			# Whether a public exploit is known for the plugin's vulnerability.
			#
			# exploit_available is the source of truth; rollups copy it from
			# their source plugins. When it is unknown (nil), Nessus's descriptive
			# exploitability_ease text is used instead.
			#
			# @return [Boolean]
			def exploitable?
				return exploit_available == true unless exploit_available.nil?

				exploitability_ease.to_s.strip.casecmp?("Exploits are available")
			end

			# Sets the CVSS base score, converting the value to a float before storage
			#
			# @param cvss_base_score [String, Numeric] the CVSS base score to store
			#
			# @return [void]
			def cvss_base_score=(cvss_base_score)
				write_attribute(:cvss_base_score, cvss_base_score.to_f)
			end

			# Returns the CVSS base score as a string
			#
			# @return [String] the CVSS base score
			def cvss_base_score
				read_attribute(:cvss_base_score).to_s
			end

			class << self

				# Queries for all risks based on Plugin.risk_factor
				#
				# @return [Array] of all risks
				def risks
					critical_risks + high_risks + medium_risks + low_risks + none_risks
				end

				# Queries for all the critical risks based on Plugin.risk_factor
				#
				# @return [ActiveRelation] of Critical Risks
				def critical_risks
					where(:risk_factor => "Critical")
				end

				#Queries for all the critical risks based on Plugin.risk_factor
				#
				# @return [ActiveRelation] of High Risks
				def high_risks
					where(:risk_factor => "High")
				end

				# Queries for all the critical risks based on Plugin.risk_factor
				#
				# @return [ActiveRelation] of Medium Risks
				def medium_risks
					where(:risk_factor => "Medium")
				end

				# Queries for all the critical risks based on Plugin.risk_factor
				#
				# @return [ActiveRelation] of Low Risks
				def low_risks
					where(:risk_factor => "Low")
				end

				# Queries for all the critical risks based on Plugin.risk_factor
				#
				# @return [ActiveRelation] of None Risks
				def none_risks
					where(:risk_factor => "None")
				end

				# Queries for all plugins that are flagged as being in the news
				#
				# @return [ActiveRecord::Relation] plugins where in_the_news is true
				def in_the_news
					where(:in_the_news => true)
				end

				# Generates a bar chart of the top critical findings by plugin count
				#
				# @param limit [Integer] maximum number of plugins to include (default 10)
				#
				# @return [StringIO] Object containing the generated PNG image
				def top_by_count_graph(limit=10)
					g = Gruff::Bar.new(GRAPH_WIDTH)
					g.title = sprintf "Top %d Critical Findings By Plugin", Item.risks_by_plugin(limit).to_a.count
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					Item.risks_by_plugin(limit).to_a.each do |plugin|
						plugin_name = Plugin.find_by(:id => plugin.plugin_id).plugin_name

						#We need to filter the names a little to make everything look nice on the graph
						#@TODO this concept should be added to the database via a yaml file
						plugin_name = case plugin.plugin_id
							when 35362 then plugin_name.split(":")[0]
							when 34477 then plugin_name.split(":")[0]
							when 35635 then plugin_name.split(":")[0]
							when 21564 then "VNC Remote Authentication Bypass"
							when 38664 then "Intel Common Base Agent Remote Command Execution"
							when 42411 then "Windows SMB Shares Unprivileged Access"
							else
								plugin_name = Plugin.find_by(:id => plugin.plugin_id).plugin_name
						end

						if plugin_name =~ /^(MS\d{2}-\d{3}):/
							plugin_name = $1
						end

						g.data(plugin_name, Item.where(:plugin_id => plugin.plugin_id).count)
					end

					image = g.to_image
					image.format = 'png'
			
					#puts image.inspect
					#puts image.methods
			
                                        StringIO.new(image.to_blob)
                                end

				# Generates a pie chart showing vulnerability root cause distribution
				#
				# Categories are Vendor Patch, Vendor Support, and Configuration.
				#
				# @return [String] filename of the generated PNG image
				def root_cause_graph
					g = Gruff::Pie.new(GRAPH_WIDTH)
					g.title = sprintf "Vulnerability Root Cause"
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::ALT_GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					g.data('Vendor Patch', Plugin.where(:root_cause => 'Vendor Patch').count)
					g.data('Vendor Support', Plugin.where(:root_cause => 'Vendor Support').count)
					g.data('Configuration', Plugin.where(:root_cause => 'Configuration').count)

					image = g.to_image
					image.format = 'png'
			
					#puts image.inspect
					#puts image.methods
			
					StringIO.new(image.to_blob)
				end

				# Generates descriptive text explaining the root cause graph categories
				#
				# @return [String] narrative text describing Vendor Patch, Vendor Support, and Configuration categories
				def root_cause_graph_text
					graph_text = "This graph shows the basic root cause of a vulnerability, the data is broken up into " +
					"three categories. Vendor Patch, Vendor Support and Configuration.\n\n"

					graph_text << "Vendor Patch represents vulnerabilities from missing patches. IE missing Microsoft patches.\n"
					graph_text << "Vendor Support represents vulnerabilities caused by the lack of vendor support. IE unsupported software.\n"
					graph_text << "Configuration represents vulnerabilities caused by misconfiguration of software or hardware. IE default passwords.\n\n"

					return graph_text
				end
			end
		end
	end
end
