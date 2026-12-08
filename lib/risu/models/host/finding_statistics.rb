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
		class Host < ActiveRecord::Base
			# Hosts ranked or selected by their findings.
			module FindingStatistics
				# Returns the top N most vulnerable hosts sorted by finding count
				#
				# @param n [Integer] number of top hosts to return
				#
				# @return [Array<ActiveRecord::Relation>] the top N host records by vulnerability count
				def top_n_vulnerable(n)
					hosts = Item.risks_by_host(Host.count).size
					hosts = hosts.sort_by {|k, v| v}
					hosts.reverse!

					i = 0
					hosts[0...n].each do |host_id, count|
						hosts[i] = Host.where(:id => host_id)
						i = i + 1
					end

					hosts[0...n]
				end

				# Returns unique hosts with critical findings, sorted by count descending
				#
				# @return [Array<Array(Integer, Integer)>] pairs of [host_id, finding_count]
				def unique_hosts_with_critical
					hosts = Item.critical_risks_by_host(Host.all.size).size
					hosts = hosts.sort_by {| _k, v | v}
					hosts.reverse!
				end

				# Returns unique hosts with high findings, sorted by count descending
				#
				# @return [Array<Array(Integer, Integer)>] pairs of [host_id, finding_count]
				def unique_hosts_with_high
					hosts = Item.high_risks_by_host(Host.all.size).size
					hosts = hosts.sort_by {| _k, v | v}
					hosts.reverse!
				end

				# Returns the count of unique hosts that have critical or high findings
				#
				# @return [Integer] number of unique hosts with critical or high severity findings
				def unique_hosts_with_critical_and_high_count
					unique_hosts_with_critical_and_high().size
				end

				# Returns unique host IDs that have either critical or high findings
				#
				# @return [Array<Integer>] deduplicated list of host IDs
				def unique_hosts_with_critical_and_high
					hosts = Array.new
					crit = Item.critical_risks_by_host(Host.all.size)

					crit.each do |item|
						hosts.push(item.host_id)
					end

					high = Item.high_risks_by_host(Host.all.size)

					high.each do |item|
						hosts.push(item.host_id)
					end

					hosts.uniq
				end

				# Returns the count of unique hosts with common missing rollup patches
				#
				# @return [Integer] number of unique hosts missing common patches
				def unique_hosts_with_common_missing_patches_count
					unique_hosts_with_common_missing_patches().size
				end

				# Returns unique host IDs that are missing common rollup patches
				#
				# Checks each host against Risu Rollup Plugins family to identify
				# hosts with commonly missing software patches.
				#
				# @return [Array<Integer>] deduplicated list of host IDs missing common patches
				def unique_hosts_with_common_missing_patches
					results = Array.new

					common_patches = Plugin.where(:family_name => "Risu Rollup Plugins").group(:id)
					hosts = Host.all

					hosts.each do |host|
						common_patches.each do |plugin|
							results.push(host.id) if host.items.where(:plugin_id => plugin.id).count > 0
						end
					end

					results.uniq
				end

				def uniquie_hosts_with_critical_high_common
					hosts = unique_hosts_with_common_missing_patches() + unique_hosts_with_critical_and_high()
					hosts.uniq
				end

				def uniquie_hosts_with_critical_high_common_count
					uniquie_hosts_with_critical_high_common().size
				end
			end

			extend FindingStatistics
		end
	end
end
