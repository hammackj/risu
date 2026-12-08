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
			# Finding counts, rankings and the vulnerable host percentages.
			module FindingStatistics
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

				# Findings per service, the data behind the Risks by Service chart.
				#
				# @param limit [Integer] the most services, see risks_by_service
				# @return [Array<Array(String, Integer)>] service name and its number of
				#   findings of any severity
				def risks_by_service_counts(limit=10)
					Item.risks_by_service(limit).to_a.map do |service|
						[service.svc_name, Item.all.where(:svc_name => service.svc_name).count]
					end
				end

				# Active findings per severity, the data behind the Risks by Severity
				# chart.
				#
				# @return [Hash{String => Integer}] "Critical", "High", "Medium" and
				#   "Low" counts
				def severity_counts
					{
						"Critical" => Item.critical_risks.count,
						"High" => Item.high_risks.count,
						"Medium" => Item.medium_risks.count,
						"Low" => Item.low_risks.count
					}
				end

				# Findings per STIG category, the data behind the STIGs by Severity
				# chart.
				#
				# @return [Hash{String => Integer}] "Cat I", "Cat II" and "Cat III" counts
				def stig_severity_counts
					{
						"Cat I" => Item.stig_findings("I").count,
						"Cat II" => Item.stig_findings("II").count,
						"Cat III" => Item.stig_findings("III").count
					}
				end

				# Findings above informational with and without a public exploit, the
				# data behind the Exploitability chart.
				#
				# @return [Hash{Symbol => Integer}] :exploitable and :not_exploitable
				def exploitability_counts
					exploitable = Item.joins("INNER JOIN plugins ON plugins.id = items.plugin_id")
						.where("plugins.exploit_available = ?", true)
						.where("items.severity > 0").count

					{ :exploitable => exploitable, :not_exploitable => Item.where("severity > 0").count - exploitable }
				end

				# Age brackets of the plugins with critical or high findings, by
				# vulnerability publication date, the data behind the Findings by Patch
				# Age chart. Each plugin is counted once; plugins without a
				# publication date are left out.
				#
				# @param today [Date]
				# @return [Hash{String => Integer}] "<3mo", "3-6mo", "6mo-1yr", "1-3yr"
				#   and ">3yr" counts, in that order
				def findings_by_age_counts(today = Date.today)
					brackets = { "<3mo" => 0, "3-6mo" => 0, "6mo-1yr" => 0, "1-3yr" => 0, ">3yr" => 0 }

					Plugin.where(:id => Item.with_original_severity([3, 4]).select(:plugin_id))
						.where.not(:vuln_publication_date => nil)
						.pluck(:vuln_publication_date).each do |published|
						days = (today - published.to_date).to_i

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

					brackets
				end

				# The hosts with the most findings above informational, the data
				# behind the Top Hosts by Finding Count chart.
				#
				# @param limit [Integer] the most hosts
				# @return [Array<Array(String, Integer)>] host IP (or name when it has
				#   no IP) and finding count, most findings first
				def top_hosts_by_finding_count(limit=10)
					counts = Item.where("severity > 0").group(:host_id).order("count_all DESC").limit(limit).count
					labels = Host.where(:id => counts.keys).pluck(:id, :ip, :name).to_h { |id, ip, name| [id, ip || name] }

					counts.filter_map { |host_id, count| [labels[host_id], count] if labels.key?(host_id) }
				end

				# Queries for all the Critical risks by host
				#
				# @deprecated This function shouldn't be used it has been replaced by critical_risks_by_host
				#
				# @param limit Limits the result to a specific number, default 10
				#
				#
				# => "SELECT  \"items\".* FROM \"items\" INNER JOIN \"hosts\" ON \"hosts\".\"id\" = \"items\".\"host_id\" WHERE \"items\".\"plugin_id\" != 1 AND \"items\".\"severity\" = 4 GROUP BY \"items\".\"host_id\" ORDER BY count(*) desc LIMIT 10"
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
			end

			extend FindingStatistics
		end
	end
end
