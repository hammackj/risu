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
			# Display name of each finding severity, as Nessus names risk factors.
			SEVERITY_NAMES = { 4 => "Critical", 3 => "High", 2 => "Medium", 1 => "Low", 0 => "None" }.freeze

			# Findings by severity, original or active.
			#
			# A rollup replaces the findings it merges by setting their severity to -1
			# and keeping the original in real_severity. The plain severity scopes
			# (critical_risks and so on) count active findings, rollups included; the
			# original_* and raw_* scopes count what the scanner reported.
			module FindingQueries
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

				# Queries for all the unique Critical findings and sorts them by count
				#
				# @return [ActiveRecord::Relation] with the query results
				def critical_risks_unique_sorted
					#Item.select("items.*").select("count(*) as count_all").where(:severity => 4).group(:plugin_id).order("count_all DESC")
					Item.where(:severity => 4).group(:plugin_id).order(Arel.sql('COUNT(*) DESC'))
				end

				# Queries for all the unique high risks in the database
				#
				# @return [ActiveRecord::Relation] with the query results
				def high_risks_unique
					where(:severity => 3).joins(:plugin).order("plugins.cvss_base_score").group(:plugin_id)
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

				# Queries for all unique risks and sorts them by count
				#
				# @return [ActiveRecord::Relation] with the query results
				def all_risks_unique_sorted
				    select("items.*").select("count(*) as count_all").group(:plugin_id).order("count_all DESC")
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

				# Queries for all DISA Stig findings by category
				#
				# @param category The DISA Stig category I, II, III
				#
				# @return [ActiveRecord::Relation] with the query results
				def stig_findings(category="I")
					where('plugin_id IN (:plugins)', :plugins => Plugin.where(:stig_severity => category).select(:id)).order("severity DESC")
				end

				# IDs of the findings from plugins in the Risu Rollup Plugins family,
				# by plugin then finding ID.
				#
				# @return [Array<Integer>]
				def common_patch_risks
					rollups = Plugin.where(:family_name => "Risu Rollup Plugins").select(:id)

					Item.where(:plugin_id => rollups).order(:plugin_id, :id).pluck(:id)
				end

				# IDs of the rollup findings (common_patch_risks), then the critical
				# and the high findings. A critical or high rollup finding is listed
				# twice, so the count matches the sum of the three groups.
				#
				# @return [Array<Integer>]
				def critical_high_common_risks
					common_patch_risks + Item.critical_risks.order(:id).pluck(:id) + Item.high_risks.order(:id).pluck(:id)
				end

				def critical_high_common_risks_count
					critical_high_common_risks().size
				end

				# Returns the plugin that this [Item] belongs to
				#
				# @return [Plugin] the that this [Item] references
				def plugin
					Plugin.where(:id => Item.first.attributes["plugin_id"])
				end
			end

			extend FindingQueries
		end
	end
end
