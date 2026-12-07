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
	module Parsers
		module Nessus
			module PostProcess
				class RiskScore < Risu::Base::PostProcessBase

					#
					def initialize
						@info =
						{
							:description => "RiskScore Calculator",
							:plugin_id => 0
						}						
					end

					# Weight per CVSS point per day of public exposure
					DAY_WEIGHT = 0.8

					# Multiplier for findings with a public exploit. A larger risk
					# score means a higher risk (reports sort it descending), so
					# exploitable findings are weighted up; others use 1.0.
					EXPLOITABLE_FACTOR = 1.5

					# Risk score of a single finding:
					#
					#   cvss_base_score * days_public * DAY_WEIGHT * exploit_factor
					#
					# where days_public is the number of days since the vulnerability
					# was published (1 if unknown or in the future), cvss_base_score is
					# 0 when the plugin has none, and exploit_factor is
					# EXPLOITABLE_FACTOR when an exploit is available, otherwise 1.0.
					#
					# @param plugin [Plugin]
					# @param today [Date]
					#
					# @return [Float]
					def self.score plugin, today = Date.today
						cvss_base_score = plugin.cvss_base_score.to_f

						days_public = 1
						days_public = [(today - plugin.vuln_publication_date.to_date).to_i, 1].max unless plugin.vuln_publication_date.nil?

						exploit_factor = plugin.exploit_available? ? EXPLOITABLE_FACTOR : 1.0

						cvss_base_score * days_public * DAY_WEIGHT * exploit_factor
					end

					# Calculates the RiskScore for each Item, which is the RiskScore
					# of its Plugin, see .score
					#
					# @param today [Date]
					def calculate_item_risk_score today = Date.today
						plugin_scores = Plugin.all.to_h { |plugin| [plugin.id, RiskScore.score(plugin, today)] }

						Item.find_each do |item|
							item.update!(:risk_score => plugin_scores.fetch(item.plugin_id, 0.0))
						end
					end

					# A Plugin's RiskScore is the sum of its Items' RiskScores
					def calculate_plugin_risk_score
						sums = Item.group(:plugin_id).sum(:risk_score)

						Plugin.find_each do |plugin|
							plugin.update!(:risk_score => sums.fetch(plugin.id, 0))
						end
					end

					# A Host's RiskScore is the sum of the RiskScores of its original
					# scanner findings (Item.original_findings).
					#
					# Rollup items are left out: they stand in for original findings
					# that are kept (at severity -1) as evidence, so counting both
					# would count each rolled up vulnerability twice. With this rule a
					# host's score is the same whether or not rollups have run.
					def calculate_host_risk_score
						sums = Item.original_findings.group(:host_id).sum(:risk_score)

						#@TODO weighting goes here
						Host.find_each do |host|
							host.update!(:risk_score => sums.fetch(host.id, 0))
						end
					end

					#
					def run
						ActiveRecord::Base.transaction do
							calculate_item_risk_score()
							calculate_plugin_risk_score()
							calculate_host_risk_score()
						end
					end
				end
			end
		end
	end
end
