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
			# Which hosts Nessus scanned with credentials.
			module AuthenticationCoverage
				# Whether Nessus scanned each host with credentials, from its
				# Credentialed_Scan host property.
				#
				# A host with several Credentialed_Scan properties counts as
				# credentialed when any of them is "true". Hosts without the property
				# are left out, and properties of hosts that no longer exist are
				# ignored.
				#
				# @return [Hash{Integer => Boolean}] host ID => credentialed
				def credentialed_scan_states
					HostProperty.where(:name => "Credentialed_Scan", :host_id => Host.select(:id))
						.pluck(:host_id, :value)
						.each_with_object({}) do |(host_id, value), states|
							states[host_id] = states[host_id] || value.to_s.strip.casecmp?("true")
						end
				end

				# Authenticated and unauthenticated host counts. Hosts without a
				# Credentialed_Scan property count as unauthenticated, so the two
				# always add up to Host.count.
				#
				# @return [Hash{String => Integer}] "auth" and "unauth" counts
				def authentication_counts
					auth = credentialed_scan_states.count { |_host_id, credentialed| credentialed }

					{ "auth" => auth, "unauth" => Host.count - auth }
				end

				# The series of the authentication coverage chart.
				#
				# @return [Array<Array(String, Integer)>] label and count of each
				#   non-empty category
				def auth_coverage_graph_data
					counts = authentication_counts

					[
						["Authenticated (#{counts['auth']})", counts["auth"]],
						["Unauthenticated (#{counts['unauth']})", counts["unauth"]]
					].select { |_label, value| value > 0 }
				end
			end

			extend AuthenticationCoverage
		end
	end
end
