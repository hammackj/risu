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

			# Report text about the findings: chart narratives, the patch management
			# rating and the vulnerable host percentages as text.
			module Narrative
				# Generates text for the Risks by Service graph
				#
				# @deprecated
				# @return [String] Text based on the Risks by Service graph
				def risks_by_service_graph_text
					"This graph is a representation of the findings found by service. This graph can help " +
					"understand what services are running on the network and if they are vulnerable, where " +
					"the risks are and how they should be protected.\n\n"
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
			end

			extend Narrative
		end
	end
end
