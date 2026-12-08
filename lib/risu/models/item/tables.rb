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
		class Item < ActiveRecord::Base
			# Findings as table rows and Prawn tables, and plugin names cleaned up for
			# reports.
			module Tables
				# Scrubs a plugin name to remove extraneous annotations
				#
				# Strips parenthetical tags such as "(remote check)", "(remote)",
				# "(uncredentialed check)", and VMSA identifiers from plugin names.
				#
				# @param name [String] the raw plugin name to clean
				#
				# @return [String] the cleaned plugin name with annotations removed
				def scrub_plugin_name name

					#puts "-#{name.inspect}-"

					# new_name = name.gsub("(remote check)", "")
					# new_name = new_name.gsub("(remote)", "")
					# new_name = new_name.gsub("(uncredentialed check)", "")
					# new_name = new_name.gsub(/\(VMSA-\d{4}-\d{4}\)/, "")

					new_name = name.dup

					# Remove specific parentheses terms
					new_name.gsub!(/\(remote check\)/i, "")
					new_name.gsub!(/\(remote\)/i, "")
					new_name.gsub!(/\(uncredentialed check\)/i, "")

					# Remove any (VMSA-xxxx-xxxx)
					new_name.gsub!(/\(VMSA[\u2010-\u2015\-]\d{4}[\u2010-\u2015\-]\d{4}\)/i, "")

					# Optional: remove extra whitespace
					new_name.strip!
					new_name.squeeze!(" ")

					# Overly reductive
					#new_name = name.gsub(/(\(\d.*\))/, "")

					return new_name
				end

				# Returns notable findings sorted by severity, then CVSS score, then count
				#
				# Excludes Risu Rollup Plugins. Each entry is [plugin_name, count],
				# ordered by descending severity, then descending CVSS base score,
				# then descending host count.
				#
				# @return [Array<Array(String, Integer)>] sorted pairs of [plugin_name, count]
				def top_10_sorted
					raw = notable_order_by_cvss_raw
					data = Array.new

					raw.each do |vuln|
						plugin_id = vuln[0]
						count = vuln[1]

						plugin = Plugin.find_by(:id => plugin_id)
						next if plugin.nil?

						name = scrub_plugin_name(plugin.plugin_name)
						severity = plugin.risk_factor || "None"
						cvss = plugin.cvss_base_score.to_f || 0.0

						data.push([name, count, severity, cvss])
					end

					severity_order = { "Critical" => 4, "High" => 3, "Medium" => 2, "Low" => 1, "None" => 0 }

					data = data.sort_by do |row|
						[-(severity_order[row[2]] || 0), -row[3], -row[1]]
					end

					# Return only name and count for the table
					data.map { |row| [row[0], row[1]] }
				end

				# Returns common rollup patches as [plugin_name, count] pairs sorted by count descending
				#
				# @return [Array<Array(String, Integer)>] sorted pairs of [plugin_name, count]
				def common_patches_sorted
					raw = common_patches_order_by_cvss_raw
					data = Array.new

					raw.each do |vuln|
						row = Array.new
						plugin_id = vuln[0]
						count = vuln[1]

						name = scrub_plugin_name(Plugin.find_by(:id => plugin_id).plugin_name)

						row.push(name)
						row.push(count)
						data.push(row)
					end

					data = data.sort do |a, b|
						b[1] <=> a[1]
					end

					return data
				end

				# Renders a Prawn PDF table of the top 10 notable findings
				#
				# @param output [Prawn::Document] the PDF document to render the table into
				#
				# @return [void]
				def top_10_table(output)
					headers = ["Description", "Count"]
					header_widths = {0 => (output.bounds.width - 50), 1 => 50}

					data = top_10_sorted

					output.table([headers] + data[0..9], :header => true, :column_widths => header_widths, :width => output.bounds.width) do
						row(0).style(:font_style => :bold, :background_color => 'cccccc')
						cells.borders = [:top, :bottom, :left, :right]
					end
				end

				# Renders a Prawn PDF table of the top 10 common missing patches
				#
				# @param output [Prawn::Document] the PDF document to render the table into
				#
				# @return [void]
				def common_patches_table(output)
					headers = ["Description", "Count"]
					header_widths = {0 => (output.bounds.width - 50), 1 => 50}

					data = common_patches_sorted

					output.table([headers] + data[0..9], :header => true, :column_widths => header_widths, :width => output.bounds.width) do
						row(0).style(:font_style => :bold, :background_color => 'cccccc')
						cells.borders = [:top, :bottom, :left, :right]
					end
				end

				# Builds a array of findings with their exploitablity values
				#
				# @param [ActiveRecord::Relation] findings to build matrix on
				#
				# @return [Array] with the rows of name, total, core, metasploit, canvas, exploithub, d2elliot
				def exploitablity_matrix findings
					results = Array.new

					findings.each do |item|
						plugin = Plugin.where(:id => item.plugin_id).first

						name = scrub_plugin_name(plugin.plugin_name)
						total = Item.where(:plugin_id => item.plugin_id).count
						core = plugin.exploit_framework_core? ? "Yes" : nil
						metasploit = plugin.exploit_framework_metasploit? ? "Yes" : nil
						canvas = plugin.exploit_framework_canvas? ? "Yes" : nil
						exploithub = plugin.exploit_framework_exploithub? ? "Yes" : nil
						d2elliot = plugin.exploit_framework_d2_elliot? ? "Yes" : nil

						results.push [name, total, core, metasploit, canvas, exploithub, d2elliot]
					end

					return results
				end
			end

			extend Tables
		end
	end
end
