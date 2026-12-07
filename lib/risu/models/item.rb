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

			# Display name of each finding severity, as Nessus names risk factors.
			SEVERITY_NAMES = { 4 => "Critical", 3 => "High", 2 => "Medium", 1 => "Low", 0 => "None" }.freeze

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

				# Original scanner findings (evidence), including those hidden by a
				# rollup post processor. Excludes the rollup items themselves.
				#
				# Rows imported before rollup_finding existed have NULL there and
				# are treated as original findings.
				#
				# @return [ActiveRecord::Relation] with the query results
				def original_findings
					where(:rollup_finding => [false, nil])
				end

				# Original scanner findings whose original severity is in +severities+.
				#
				# A rollup post processor sets a finding's severity to -1 and keeps
				# its original severity in real_severity; this matches on whichever
				# applies, so findings stay visible to reports that care about the
				# underlying vulnerability (its plugin, publication date, ...) rather
				# than the consolidated rollup.
				#
				# @param severities [Integer, Array<Integer>] original severities to match
				#
				# @return [ActiveRecord::Relation] with the query results
				def with_original_severity severities
					severities = Array(severities)

					original_findings.where(
						"(items.severity IN (:sev)) OR (items.severity = -1 AND items.real_severity IN (:sev))",
						:sev => severities
					)
				end

				# Queries for all risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def risks
					where(:severity => [0,1,2,3,4])
				end

				# Each active finding once per host: rolled-up originals (severity
				# -1) are left out, and a finding reported on several ports of a
				# host takes the highest of their severities.
				#
				# Severity is the host's own: a rollup item carries the highest
				# severity of that host's findings, which can differ from the rollup
				# plugin's risk_factor (the highest across all hosts).
				#
				# Ordered by severity (highest first), then CVSS base score (highest
				# first), plugin ID and host address.
				#
				# @param severities [Array<Integer>] severities to include; a host is
				#   included when its highest severity for the finding is one of them
				#
				# @return [Array<Hash>] with :plugin, :host, :severity (Integer 0-4),
				#   :risk_factor (the severity's name, see SEVERITY_NAMES) and
				#   :plugin_name (the item's finding name)
				def host_findings severities = [0, 1, 2, 3, 4]
					rows = risks.group(:plugin_id, :host_id).having(Arel.sql("MAX(items.severity) IN (#{Array(severities).map { |sev| Integer(sev) }.join(', ')})")).pluck(:plugin_id, :host_id,
						Arel.sql("MAX(items.severity)"), Arel.sql("MIN(items.plugin_name)"))

					plugins = Plugin.where(:id => rows.map(&:first).uniq).index_by(&:id)
					hosts = Host.where(:id => rows.map { |row| row[1] }.uniq).index_by(&:id)

					findings = rows.filter_map do |plugin_id, host_id, severity, plugin_name|
						plugin = plugins[plugin_id]
						host = hosts[host_id]
						next if plugin.nil? || host.nil?

						{
							:plugin => plugin,
							:host => host,
							:severity => severity.to_i,
							:risk_factor => SEVERITY_NAMES[severity.to_i],
							:plugin_name => plugin_name
						}
					end

					findings.sort_by do |finding|
						[
							-finding[:severity],
							-(finding[:plugin].cvss_base_score.nil? ? -1.0 : finding[:plugin].cvss_base_score.to_f),
							finding[:plugin].id,
							Host.ip_sort_key(finding[:host].ip, finding[:host].id)
						]
					end
				end

				# Queries for all the critical risks in the database
				#
				# Includes consolidated rollup findings (their constituent items are
				# downgraded to severity -1, so counting by severity does not double
				# count). This keeps severity totals consistent with the unique
				# (per-plugin) counts and the by-severity graph.
				#
				# @return [ActiveRecord::Relation] with the query results
				def critical_risks
					where(:severity => 4)
				end

				# Queries for all the real critical risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def raw_critical_risks
					where(:severity => 4)
				end

				# Queries for all the high risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def high_risks
					where(:severity => 3)
				end

				# Queries for all the real  high risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def raw_high_risks
					where(:severity => 3)
				end

				# Queries for all the medium risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def medium_risks
					where(:severity => 2)
				end

				def raw_medium_risks
					where(:severity => 2)
				end

				# Queries for all the low risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def low_risks
					where(:severity => 1)
				end

				def raw_low_risks
					where(:severity => 1)
				end

				# Queries for all the info risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def info_risks
					where(:severity => 0)
				end

				def raw_info_risks
					where(:severity => 0)
				end

				# Queries for all the unique Critical risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def critical_risks_unique
					where(:severity => 4).joins(:plugin).order("plugins.cvss_base_score").group(:plugin_id)
				end

				# Queries for all the unique high risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def high_risks_unique
					where(:severity => 3).joins(:plugin).order("plugins.cvss_base_score").group(:plugin_id)
				end

				# Queries for all the unique Critical findings and sorts them by count
				#
				# @return [ActiveRecord::Relation] with the query results
				def critical_risks_unique_sorted
					#Item.select("items.*").select("count(*) as count_all").where(:severity => 4).group(:plugin_id).order("count_all DESC")
					Item.where(:severity => 4).group(:plugin_id).order(Arel.sql('COUNT(*) DESC'))
				end

				# Queries for all the unique high findings and sorts them by count
				#
				# @return [ActiveRecord::Relation] with the query results
				def high_risks_unique_sorted
					Item.where(:severity => 3).group(:plugin_id).order(Arel.sql('COUNT(*) DESC'))
					#select("items.*").select("count(*) as count_all").where(:severity => 3).group(:plugin_id).order("count_all DESC")
				end

				# Queries for all the unique medium risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def medium_risks_unique

					where(:severity => 2).joins(:plugin).order("plugins.cvss_base_score").group(:plugin_id)
				end

				# Queries for all the unique medium findings and sorts them by count
				#
				# @return [ActiveRecord::Relation] with the query results
				def medium_risks_unique_sorted
					Item.where(:severity => 2).group(:plugin_id).order(Arel.sql('COUNT(*) DESC'))
					#select("items.*").select("count(*) as count_all").where(:severity => 2).group(:plugin_id).order("count_all DESC")
				end

				# Queries for all the unique low risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def low_risks_unique
					where(:severity => 1).joins(:plugin).order("plugins.cvss_base_score").group(:plugin_id)
				end

				# Queries for all the unique low findings and sorts them by count
				#
				# @return [ActiveRecord::Relation] with the query results
				def low_risks_unique_sorted
					select("items.*").select("count(*) as count_all").where(:severity => 1).group(:plugin_id).order("count_all DESC")
				end

				# Queries for all the unique info risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def info_risks_unique
					#where(:severity => 0).joins(:plugin).order(:cvss_base_score).group(:plugin_id)
					where(:severity => 0).joins(:plugin).order("plugins.cvss_base_score").group(:plugin_id)
				end

				# Queries for all the unique info findings and sorts them by count
				#
				# @return [ActiveRecord::Relation] with the query results
				def info_risks_unique_sorted
					select("items.*").select("count(*) as count_all").where(:severity => 0).group(:plugin_id).order("count_all DESC")
				end

				# Queries for all the risks grouped by service type, used for the Vulnerabilities by Service graph
				#
				# @TODO rewrite
				# @return [ActiveRecord::Relation] with the query results
				def risks_by_service(limit=10)
					select("items.*").select("count(*) as count_all").where("svc_name != 'unknown' and svc_name != 'general'").group(:svc_name).order("count_all DESC").limit(limit)
				end

				# Queries for all the Critical risks by plugin
				#
				# @TODO rewrite
				# @param limit Limits the result to a specific number, default 10
				#
				# @return [ActiveRecord::Relation] with the query results
				def risks_by_plugin(limit=10)
					select("items.*").select("count(*) as count_all").joins(:plugin).where("plugin_id != 1").where(:severity => 4).group(:plugin_id).order("count_all DESC").limit(limit)
				end

				# Queries for all the Critical risks by host
				#
				# @deprecated This function shouldn't be used it has been replaced by critical_risks_by_host
				#
				# @param limit Limits the result to a specific number, default 10
				#
				#
				# => "SELECT  \"items\".* FROM \"items\" INNER JOIN \"hosts\" ON \"hosts\".\"id\" = \"items\".\"host_id\" WHERE \"items\".\"plugin_id\" != 1 AND \"items\".\"severity\" = 4 GROUP BY \"items\".\"host_id\" ORDER BY count(*) desc LIMIT 10"
				#
				#
				#
				#

				# @return [ActiveRecord::Relation] with the query results
				def risks_by_host(limit=10)
					#select("items.*").select("count(*) as count_all").joins(:host).where("plugin_id != 1").where(:severity => 4).group(:host_id).order("count_all DESC").limit(limit)
					#Item.joins(:host).where.not(plugin_id: 1).where(:severity => 4).group(:host_id).order(Arel.sql('COUNT(*) DESC')).limit(limit)
					Item.joins(:host).where.not(plugin_id: 1).where(:severity => 4).group(:host_id).order(Arel.sql('COUNT(*) DESC')).limit(limit)
				end

				# Queries for all the Critical risks by host
				#
				# @param limit Limits the result to a specific number, default 10
				#
				# @return [ActiveRecord::Relation] with the query results
				def critical_risks_by_host(limit=10)
					#select("items.*").select("count(*) as count_all").joins(:host).where("plugin_id != 1").where(:severity => 4).group(:host_id).order("count_all DESC").limit(limit)
					Item.joins(:host).where.not(plugin_id: 1).where(:severity => 4).group(:host_id).order(Arel.sql('COUNT(*) DESC')).limit(limit)
				end

				# Queries for all the High risks by host
				#
				# @param limit Limits the result to a specific number, default 10
				#
				# @return [ActiveRecord::Relation] with the query results
				def high_risks_by_host(limit=10)
					#select("items.*").select("count(*) as count_all").joins(:host).where("plugin_id != 1").where(:severity => 3).group(:host_id).order("count_all DESC").limit(limit)

					Item.joins(:host).where.not(plugin_id: 1).where(:severity => 3).group(:host_id).order(Arel.sql('COUNT(*) DESC')).limit(limit)
				end

				# Queries for all the Medium risks by host
				#
				# @param limit Limits the result to a specific number, default 10
				#
				# @return [ActiveRecord::Relation] with the query results
				def medium_risks_by_host(limit=10)
					#select("items.*").select("count(*) as count_all").joins(:host).where("plugin_id != 1").where(:severity => 2).group(:host_id).order("count_all DESC").limit(limit)
					Item.joins(:host).where.not(plugin_id: 1).where(:severity => 2).group(:host_id).order(Arel.sql('COUNT(*) DESC')).limit(limit)
				end

				# Queries for all the Low risks by host
				#
				# @param limit Limits the result to a specific number, default 10
				#
				# @return [ActiveRecord::Relation] with the query results
				def low_risks_by_host(limit=10)
					#select("items.*").select("count(*) as count_all").joins(:host).where("plugin_id != 1").where(:severity => 1).group(:host_id).order("count_all DESC").limit(limit)
					Item.joins(:host).where.not(plugin_id: 1).where(:severity => 1).group(:host_id).order(Arel.sql('COUNT(*) DESC')).limit(limit)
				end

				# Queries for all the hosts with the Microsoft patch summary plugin (38153)
				#
				# @return [ActiveRecord::Relation] with the query results
				def ms_patches
					where(:plugin_id => 38153).joins(:host)
				end

				# Queries for all host with the Microsoft Update Summary plugin(12028)
				#
				# @return [ActiveRecord::Relation] with the query results
				def ms_update
					where(:plugin_id => 12028).joins(:host)
				end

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

				# Queries for all DISA Stig findings by category
				#
				# @param category The DISA Stig category I, II, III
				#
				# @return [ActiveRecord::Relation] with the query results
				def stig_findings(category="I")
					where('plugin_id IN (:plugins)', :plugins => Plugin.where(:stig_severity => category).select(:id)).order("severity DESC")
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

				# Calculates a vulnerable host percent based on Critical and High findings
				# (unique_vuln_crit_high_count / host_count) * 100
				#
				# @deprecated
				# @return [FixNum] Percentage of vulnerable hosts
				def calculate_vulnerable_host_percent
					#patch to fix double counting
					#unique_hosts_with_critical_and_high = Host.unique_hosts_with_critical.count + Host.unique_hosts_with_high.count
					#unique_hosts_with_critical_and_high = Host.unique_hosts_with_critical_and_high_count
					host_count = Host.count
					return 0.0 if host_count.zero?

					(Host.unique_hosts_with_critical_and_high_count.to_f / host_count) * 100
				end

				def calculate_missing_common_patch_host_percent
					hosts = Host.unique_hosts_with_common_missing_patches_count
					host_percent = (hosts.to_f / Host.count.to_f) * 100
				end

				def calculate_overall_host_percent
					hosts = Host.uniquie_hosts_with_critical_high_common_count
					host_percent = (hosts.to_f / Host.count.to_f) * 100
				end

				def calculate_overall_unique_host_count
					hosts = Host.uniquie_hosts_with_critical_high_common_count
				end

				# @TODO w t f
				# @deprecated
				def calculate_vulnerable_host_percent_with_patches_applied

					exclude_list = []
					hosts = []

					risks = Item.top_10_sorted_raw[0..9]

					risks.each do |risk|
						exclude_list << risk[0]
					end

					Item.critical_risks.where.not(:plugin_id => exclude_list).each do |item|
						hosts << item.host_id
					end

					Item.high_risks.where.not(:plugin_id => exclude_list).each do |item|
						hosts << item.host_id
					end

					hosts.uniq!
					(hosts.count.to_f / Host.count.to_f) * 100
				end

				# Patch management rating for the percentage of hosts with critical or
				# high findings. The bands are continuous, so fractional percentages
				# such as 5.6 are rated like their neighbours rather than falling
				# through to :poor.
				#
				# @param risk_percent [Numeric] from {Item.calculate_vulnerable_host_percent}
				#
				# @return [Symbol] :excellent (under 6%), :great (under 11%), :good
				#   (under 16%), :fair (up to and including 20%) or :poor
				def risk_band risk_percent
					case risk_percent
						when 0...6 then :excellent
						when 6...11 then :great
						when 11...16 then :good
						when 16..20 then :fair
						else :poor
					end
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


				def common_patches_order_by_cvss_raw
					#items = Item.joins(:plugin).where(:severity => [4, 3, 2, 1]).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#items = Item.joins(:plugin).where(:severity => 4).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#items = items.merge Item.joins(:plugin).where(:severity => 3).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#items = items.merge Item.joins(:plugin).where(:severity => 2).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#items = items.merge Item.joins(:plugin).where(:severity => 1).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					# items = items.sort_by{|k,v| v}.reverse.to_h
					# results = {}
					#
					# items.each do |id, count|
					# 	if Item.where(:plugin_id => id).plugin.first.family_name != "Risu Rollup Plugins"
					# 		next
					# 	end
					#
					# 	results[id] = count;
					# end
					#
					# return results

					results = {}
					final_results = {}

					common_patches = Plugin.where(:family_name => "Risu Rollup Plugins").group(:id)
					common_patches.each do |plugin|
						count = Item.where(:plugin_id => plugin.id).count
						results[plugin.id] = count
					end

					results.each do |k,v|
						if v > 0
							final_results[k] = v
						end
					end

					results = final_results.sort_by{|k,v| v}.reverse.to_h

					return results
				end

				#
				# @TODO comment
				# @FIXME this doesn't work with PostProcess plugins
				#
				def notable_order_by_cvss_raw

					#MIGHT NOT BE CORRECT @TODO

					#return Item.joins(:plugin).where(:severity => 4).order("plugins.cvss_base_score").count(:all, :group => :plugin_id)
					#return Item.joins(:plugin).where(:severity => 4).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#critical = Item.joins(:plugin).where(:severity => 4).group(:plugin_id).distinct.count


					#critical = Item.joins(:plugin).where(:severity => 4).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#if critical.size < 10
					#	high = Item.joins(:plugin).where(:severity => 3).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#	critical = critical.merge high
					#end

					#critical =Item.joins(:plugin).where(:severity => 4).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#high = Item.joins(:plugin).where(:severity => 3).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					#critical = critical.merge high

					items = Item.joins(:plugin).where(:severity => [4, 3]).order("plugins.cvss_base_score").group(:plugin_id).distinct.count
					items = items.sort_by{|k,v| v}.reverse.to_h
					results = {}

					items.each do |id, count|
						if Item.where(:plugin_id => id).plugin.first.family_name == "Risu Rollup Plugins"
							next
						end

						results[id] = count;
					end

					return results


					#items = Item.joins(:plugin).where(:severity => [4, 3])

					#items = items.where.not("plugin.family_name" => 'Risu Rollup Plugins')

					#items.where.not(:plugin.family_name = Risu Rollup Plugins').order("plugins.cvss_base_score").group(:plugin_id).distinct.count

					#items.sort_by{|k,v| v}.to_h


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

				# Returns an array of plugin_id and plugin_name for the top 10
				# findings unsorted
				#
				# @return [Array] Unsorted top 10 findings
				def top_10_sorted_raw
					raw = notable_order_by_cvss_raw

					data = Array.new

					raw.each do |vuln|
						row = Array.new
						plugin_id = vuln[0]
						count = vuln[1]

						row.push(plugin_id)
						row.push(count)
						data.push(row)
					end

					data = data.sort do |a, b|
						b[1] <=> a[1]
					end

					return data
				end

				# Returns raw common patch data as [plugin_id, count] pairs sorted by count descending
				#
				# Filters to only include patches with a count greater than zero.
				#
				# @return [Array<Array(Integer, Integer)>] sorted pairs of [plugin_id, count]
				def common_patches_sorted_raw
					raw = common_patches_order_by_cvss_raw

					data = Array.new

					raw.each do |vuln|
						row = Array.new
						plugin_id = vuln[0]
						count = vuln[1]

						row.push(plugin_id)
						row.push(count)
						data.push(row) if count > 0
					end

					data = data.sort do |a, b|
						b[1] <=> a[1]
					end

					return data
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

				# Queries for all unique risks and sorts them by count
				#
				# @return [ActiveRecord::Relation] with the query results
				def all_risks_unique_sorted
				    select("items.*").select("count(*) as count_all").group(:plugin_id).order("count_all DESC")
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


				def common_patch_risks
					results = Array.new

					common_patches = Plugin.where(:family_name => "Risu Rollup Plugins").group(:id)

					common_patches.each do |plugin|
						items = Item.where(:plugin_id => plugin.id).to_a
						items.each do |item|
							results.push(item.id)
						end
					end

					results
				end

				def critical_high_common_risks
					results = Array.new

					common_patches = Plugin.where(:family_name => "Risu Rollup Plugins").group(:id)

					common_patches.each do |plugin|
						items = Item.where(:plugin_id => plugin.id).to_a
						items.each do |item|
							results.push(item.id)
						end
					end

					items = Item.critical_risks.to_a
					items.each do |item|
						results.push(item.id)
					end

					items = Item.high_risks.to_a
					items.each do |item|
						results.push(item.id)
					end

					results
				end

				def critical_high_common_risks_count
					critical_high_common_risks().size
				end
			end
		end
	end
end
