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
	module Templates
		class HostFindingsCSVOlderThan < Risu::Base::TemplateBase

			#
			#
			def initialize
				@template_info =
				{
					:name => "host_findings_csv_older_than",
					:author => "hammackj",
					:version => "0.0.1",
					:renderer => "CSV",
					:description => "Generates a findings report by host and outputs to CSV"

				}
			end

			# Severities reported: Critical, High and Medium.
			SEVERITIES = [4, 3, 2].freeze

			# Writes one row per finding and host. The risk factor is the
			# host's own severity for the finding, not the plugin's overall
			# risk factor, see Item.host_findings.
			def csv
				Item.host_findings(SEVERITIES).each do |finding|
					host = finding[:host]
					plugin = finding[:plugin]
					vuln_publication_date = plugin.vuln_publication_date
					mac_address = host.mac.nil? ? "FF:FF:FF:FF:FF:FF" : host.mac.gsub("\n", " ")

					@output.row [
						host.ip,
						host.fqdn,
						host.netbios,
						mac_address,
						finding[:plugin_name],
						finding[:risk_factor],
						plugin.cvss_base_score,
						plugin.solution,
						vuln_publication_date&.to_s,
						is_older_than(vuln_publication_date)&.to_s
					]
				end
			end

            def is_older_than(date)

                if date.nil?
                    return nil
                end

                date_to_check = Time.new(date.to_s)

                if date_to_check < Time.now - 3.months
                    return true
                else
                    return false
                end
            end

			# Renders the header and every Critical, High and Medium finding,
			# highest severity first.
			def render output
				@output.row ["IP Address", "FQDN", "Netbios Name", "MAC Address", "Finding", "Risk Factor", "CVSS Base Score", "Solution", "Vulnerability Publication Date", "Older than 3 Months"]
				csv
			end
		end
	end
end
