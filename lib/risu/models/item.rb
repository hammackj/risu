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

		# Item Model
		#
		class Item < ActiveRecord::Base
			belongs_to :host
			belongs_to :plugin
			has_many :attachments

			# Narrative for each {Item.risk_band}.
			RISK_BAND_TEXT = {
				:excellent => "This implies that only a handful of computers are missing patches, and the current patch management is working well.",
				:great => "This implies that there is a minor patch management issue. If there is a patch management system, it should be checked for problems. " +
					"Each host should also be inspected to be certain it can receive patches.",
				:good => "This implies that there is a substantial patch management issue. If there is a patch management system, it should be checked for problems. " +
					"Each host should also be inspected to be certain it can receive patches.",
				:fair => "This implies that there is a significant patch management issue. If there is a patch management system, it should be checked for problems. " +
					"Each host should also be inspected to be certain it can receive patches.",
				:poor => "This implies that there is a critical patch management problem on the network. Any patch management solutions should " +
					"be inspected for issues and they should be corrected as soon as possible. Each host should also be inspected to be certain it can receive patches."
			}.freeze

			class << self

				# Generates a Graph of all the risks by service
				#
				# @param limit Limits the result to a specific number, default 10
				#
				# @deprecated
				# @return [StringIO] Object containing the generated PNG image
				def risks_by_service_graph(limit=10)
					g = Gruff::Pie.new(GRAPH_WIDTH)
					g.title = sprintf "Top %d Services By Vulnerability", Item.risks_by_service(limit).to_a.count
					#g.sort = false
					#g.marker_count = 1
					g.theme = {
						:colors => Risu::ALT_GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					Item.risks_by_service(limit).to_a.each do |service|
						g.data(service.svc_name, Item.all.where(:svc_name => service.svc_name).count)
					end

					image = g.to_image
					image.format = 'png'

					#puts image.inspect
					#puts image.methods

                                        StringIO.new(image.to_blob)
                                end

				# Generates text for the Risks by Service graph
				#
				# @deprecated
				# @return [String] Text based on the Risks by Service graph
				def risks_by_service_graph_text
					"This graph is a representation of the findings found by service. This graph can help " +
					"understand what services are running on the network and if they are vulnerable, where " +
					"the risks are and how they should be protected.\n\n"
				end

				# Generates a Graph of all the risks by severity
				#
				# @deprecated
				# @return [StringIO] Object containing the generated PNG image
				def risks_by_severity_graph
					g = Gruff::Bar.new(GRAPH_WIDTH)
					g.title = "Risks By Severity"
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					crit = Item.critical_risks.count
					high = Item.high_risks.count
					medium = Item.medium_risks.count
					low = Item.low_risks.count
					#info = Item.info_risks.count

					if crit.nil? then crit = 0 end
					if high.nil? then high = 0 end
					if medium.nil? then medium = 0 end
					if low.nil? then low = 0 end
					#if info.nil? then info = 0 end

					g.data("Critical", crit)
					g.data("High", high)
					g.data("Medium", medium)
					g.data("Low", low)

					image = g.to_image
					image.format = 'png'

					#puts image.inspect
					#puts image.methods

                                        StringIO.new(image.to_blob)
                                end

				# Generates a Graph of all the risks by severity
				#
				# @deprecated
				# @return [StringIO] Object containing the generated PNG image
				def stigs_severity_graph
					g = Gruff::Bar.new(GRAPH_WIDTH)
					g.title = "Stigs By Severity"
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					i = Item.stig_findings("I").count
					ii = Item.stig_findings("II").count
					iii = Item.stig_findings("III").count

					if i.nil? then i = 0 end
					if ii.nil? then ii = 0 end
					if iii.nil? then iii = 0 end

					g.data("Cat I", i)
					g.data("Cat II", ii)
					g.data("Cat III", iii)

					image = g.to_image
					image.format = 'png'

					#puts image.inspect
					#puts image.methods

					StringIO.new(image.to_blob)
				end

				# Generates a pie chart showing exploitable vs non-exploitable findings
				#
				# @return [StringIO] Object containing the generated PNG image
				def exploitability_graph
					g = Gruff::Pie.new(GRAPH_WIDTH)
					g.title = "Exploitability Breakdown"
					g.sort = false
					g.theme = {
						:colors => Risu::GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					exploitable = Item.joins("INNER JOIN plugins ON plugins.id = items.plugin_id")
						.where("plugins.exploit_available = ?", true)
						.where("items.severity > 0").count

					not_exploitable = Item.where("severity > 0").count - exploitable

					g.data("Exploitable (#{exploitable})", exploitable) if exploitable > 0
					g.data("Not Exploitable (#{not_exploitable})", not_exploitable) if not_exploitable > 0

					image = g.to_image
					image.format = 'png'
					StringIO.new(image.to_blob)
				end

				# Generates a bar chart showing findings by age bracket
				#
				# @return [StringIO] Object containing the generated PNG image
				def findings_by_age_graph
					g = Gruff::Bar.new(GRAPH_WIDTH)
					g.title = "Findings by Patch Age"
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::ALT_GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					today = Date.today
					brackets = { "<3mo" => 0, "3-6mo" => 0, "6mo-1yr" => 0, "1-3yr" => 0, ">3yr" => 0 }

					Item.with_original_severity([3, 4]).select("DISTINCT plugin_id").each do |item|
						plugin = Plugin.find_by(:id => item.plugin_id)
						next if plugin.nil? || plugin.vuln_publication_date.nil?

						days = (today - plugin.vuln_publication_date.to_date).to_i

						if days > 1095
							brackets[">3yr"] += 1
						elsif days > 365
							brackets["1-3yr"] += 1
						elsif days > 180
							brackets["6mo-1yr"] += 1
						elsif days > 90
							brackets["3-6mo"] += 1
						else
							brackets["<3mo"] += 1
						end
					end

					brackets.each { |label, count| g.data(label, count) }

					image = g.to_image
					image.format = 'png'
					StringIO.new(image.to_blob)
				end

				# Generates a bar chart showing top 10 hosts by finding count
				#
				# @return [StringIO] Object containing the generated PNG image
				def top_hosts_by_finding_count_graph(limit=10)
					g = Gruff::Bar.new(GRAPH_WIDTH)
					g.title = "Top #{limit} Hosts by Finding Count"
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					host_counts = Item.where("severity > 0")
						.group(:host_id)
						.order("count_all DESC")
						.limit(limit)
						.count

					host_counts.each do |host_id, count|
						host = Host.find_by(:id => host_id)
						next if host.nil?
						g.data(host.ip || host.name, count)
					end

					image = g.to_image
					image.format = 'png'
					StringIO.new(image.to_blob)
				end

				# Based on the risk_percent returns a adjective representative
				#
				# @param risk_percent Calculated percentage of risk based on {Item::calculate_vulnerable_host_percent}
				#
				# @deprecated
				# @return [String] Textual representation of the risk_percent
				def adjective_for_risk_text risk_percent
					risk_band(risk_percent).to_s
				end

				# Explains what the risk_percent implies about patch management, for
				# the same band as {Item.adjective_for_risk_text}.
				#
				# @deprecated
				# @return [String]
				def risk_text risk_percent
					RISK_BAND_TEXT.fetch(risk_band(risk_percent))
				end

				# @TODO change Report.title to a real variable
				# @TODO rewrite this
				# @deprecated
				def risks_by_severity_graph_text
					host_percent = calculate_vulnerable_host_percent()
					adjective = adjective_for_risk_text(host_percent)
					risk_text = risk_text(host_percent)

					graph_text = "This bar graph is a representation of the findings by severity; the " +
					"graph shows that, overall, #{Report.title} has a #{adjective} handle on the patch " +
					"management of the network. "

					#graph_text = "This bar graph is a representation of the findings by severity; the " +
					#{}"graph shows that, Overall #{Report.title} needs to implement patch management and configuration management as a priority."

					#if adjective == "good" or adjective == "fair"
					#	graph_text << "But improvements in patch management could be made to ensure an excellent rating."
					#end

					graph_text << "\n\n"

					graph_text << "The majority of the critical findings were found on #{host_percent.round}% of the total assessed computers. #{risk_text}\n\n"

					graph_text << "The systems with critical vulnerabilities represent the largest threat to the network " +
					"so, patching this group is paramount to the overall network security. It only takes one vulnerability " +
					"to create a security incident.\n\n"

					graph_text << "It should be noted that low findings and open ports represent the discovery "
					graph_text << "of network services and open ports. Typically, these are not an indication of "
					graph_text << "a serious problem and pose little to no threat. However, the correlation of "
					graph_text << "data between the different severity levels could be used to determine degree "
					graph_text << "of vulnerability for a given system.\n"

					return graph_text
				end

				# @deprecated
				def risk_percent_rounded_text
					"#{calculate_vulnerable_host_percent().round}%"
				end

				# @deprecated
				def risk_percent_patched_rounded_text
					"#{calculate_vulnerable_host_percent_with_patches_applied().round}%"
				end

				def common_patch_percent_rounded_text
					"#{calculate_missing_common_patch_host_percent().round}%"
				end

				def overall_risk_percent_rounded_text
					"#{calculate_overall_host_percent().round}%"
				end

				# @deprecated
				def risk_percent_text
					"%.2f%%" % calculate_vulnerable_host_percent()
				end

				def common_patch_percent_text
					"%.2f%%" % calculate_missing_common_patch_host_percent()
				end

				def overall_risk_percent_text
					"%.2f%%" % calculate_overall_host_percent()
				end

				# @deprecated
				def risk_percent_patched_text
					"%.2f%%" % calculate_vulnerable_host_percent_with_patches_applied()
				end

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

				# Returns the plugin that this [Item] belongs to
				#
				# @return [Plugin] the that this [Item] references
				def plugin
					Plugin.where(:id => Item.first.attributes["plugin_id"])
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
		end
	end
end

require 'risu/models/item/finding_queries'
require 'risu/models/item/finding_statistics'
