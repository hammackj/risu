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
		class UnsupportedSoftware < Risu::Base::TemplateBase
			include TemplateHelper

			def initialize
				@template_info =
				{
					:name => "unsupported_software",
					:author => "hammackj",
					:version => "0.0.1",
					:renderer => "PDF",
					:description => "Generates an Unsupported / End-of-Life Software Report"
				}
			end

			# Original severities included in the report: every scanner finding,
			# whether or not a rollup post processor has since replaced it.
			SEVERITIES = [0, 1, 2, 3, 4].freeze

			# Generic "unsupported operating system" detections, mapped to the
			# plugin names that identify a specific release of the same operating
			# system. On a host where a matching specific detection fired, the
			# generic one adds nothing and is left out. Any other unsupported
			# product on the host (an application, or an operating system that
			# is not listed here) is unrelated, so the generic detection stays.
			#
			# 33850  - Unix Operating System Unsupported Version Detection
			# 108797 - Microsoft Windows Unsupported Version Detection
			OS_REFINEMENTS = {
				33850 => /\A(?:VMware ESXi|CentOS|Red Hat Enterprise Linux|Ubuntu|Debian|SUSE|openSUSE|Fedora|Oracle Linux|Amazon Linux|AlmaLinux|Rocky Linux|Scientific Linux|Gentoo|Slackware|Linux Mint|FreeBSD|OpenBSD|NetBSD|(?:Oracle )?Solaris|(?:IBM )?AIX|HP-UX|macOS|Mac OS X|OS X)\b/i,
				108797 => /\A(?:Microsoft )?Windows (?:Server|XP|Vista|NT|\d)/i
			}.freeze

			# Findings used as evidence of unsupported software.
			#
			# Uses each finding's original severity, so findings that a rollup
			# replaced (severity -1) are still reported under their own plugin.
			#
			# @return [ActiveRecord::Relation]
			def evidence
				Item.with_original_severity(SEVERITIES)
			end

			# Plugins flagged unsupported_by_vendor, or whose name indicates an
			# unsupported / SEoL detection.
			#
			# @return [Array<Integer>] plugin IDs
			def candidate_plugin_ids
				flagged = Plugin.where(:unsupported_by_vendor => true).pluck(:id)
				named = Plugin.where("plugin_name LIKE '%Unsupported%' OR plugin_name LIKE '%SEoL%'").pluck(:id)

				(flagged + named).uniq
			end

			# Affected hosts for every unsupported software plugin with findings.
			#
			# A generic OS detection is dropped from hosts where a specific
			# detection of the same operating system (see OS_REFINEMENTS) fired,
			# and dropped entirely when no hosts remain.
			#
			# @return [Hash{Integer => Array<Integer>}] plugin ID => sorted host IDs
			def plugin_host_map
				map = Hash.new { |h, k| h[k] = [] }

				evidence.where(:plugin_id => candidate_plugin_ids).distinct.pluck(:plugin_id, :host_id).each do |plugin_id, host_id|
					map[plugin_id] << host_id
				end

				names = Plugin.where(:id => map.keys).pluck(:id, :plugin_name).to_h

				OS_REFINEMENTS.each do |generic_id, pattern|
					next unless map.key?(generic_id)

					refinements = map.keys.select { |pid| pid != generic_id && names[pid].to_s.match?(pattern) }
					map[generic_id] -= refinements.flat_map { |pid| map[pid] }
					map.delete(generic_id) if map[generic_id].empty?
				end

				map.default_proc = nil
				map.transform_values(&:sort).sort.to_h
			end

			# Plugin IDs of the unsupported software reported.
			#
			# @return [Array<Integer>]
			def active_plugins
				plugin_host_map.keys
			end

			# Skip the report entirely when no unsupported software was detected, so
			# no empty "no data" report file is produced.
			#
			# @return [Boolean] true if there is at least one finding to report
			def report_data?
				active_plugins.any?
			end

			def render output
				text Report.classification.upcase, :align => :center
				text "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"

				@output.font_size(24) do
					@output.text Report.title, :align => :left
				end
				@output.font_size(18) do
					@output.text "Unsupported / End-of-Life Software", :align => :left
					@output.text "\n"
				end
				@output.font_size(14) do
					@output.text "This report was prepared by\n#{Report.author}", :align => :left
				end
				@output.font_size(10) do
					@output.text "\n\n"
					@output.text Report.scan_date.strftime('%B %d, %Y'), :align => :left
				end

				new_page

				heading1 "Overview"

				text "Unsupported or end-of-life software is software that the vendor no longer provides " \
					"security patches or updates for. Running unsupported software poses a significant " \
					"risk because any newly discovered vulnerabilities will never be patched, leaving " \
					"systems permanently exposed."
				text "\n"

				text "This report identifies all unsupported software detected during the vulnerability " \
					"assessment. Each entry should be evaluated for upgrade or replacement as part of " \
					"the organization's patch management and lifecycle planning."
				text "\n"

				plugin_host_map = self.plugin_host_map
				active_plugins = plugin_host_map.keys

				# Summary table
				heading1 "Summary"

				text "#{active_plugins.size} unsupported software " \
					"finding#{'s' if active_plugins.size != 1} were identified across the network."
				text "\n"

				headers = ["Finding", "Severity", "Affected Hosts"]
				header_widths = {0 => (page_width - 60 - 80), 1 => 80, 2 => 60}

				summary_data = []
				active_plugins.each do |pid|
					plugin = Plugin.find_by(:id => pid)
					next if plugin.nil?

					host_count = plugin_host_map[pid].size
					severity = plugin.risk_factor || "N/A"

					summary_data << [
						Item.scrub_plugin_name(plugin.plugin_name),
						severity,
						host_count.to_s
					]
				end

				# Sort by severity
				severity_order = {"Critical" => 0, "High" => 1, "Medium" => 2, "Low" => 3, "None" => 4, "N/A" => 5}
				summary_data.sort_by! { |row| [severity_order[row[1]] || 5, -row[2].to_i] }

				@output.table([headers] + summary_data, :header => true, :column_widths => header_widths,
					:width => page_width, :row_colors => ['ffffff', 'E5E5E5']) do
					row(0).style(:font_style => :bold, :background_color => 'D0D0D0')
					cells.borders = [:top, :bottom, :left, :right]
					column(2).style(:align => :center)
				end

				text "\n"
				new_page

				# Detailed findings
				heading1 "Detailed Findings"

				active_plugins.each_with_index do |pid, idx|
					plugin = Plugin.find_by(:id => pid)
					next if plugin.nil?

					allowed_hosts = plugin_host_map[pid] || []
					items = Item.where(:plugin_id => pid, :host_id => allowed_hosts).where("severity >= 0")
					next if items.count == 0

					heading2 Item.scrub_plugin_name(plugin.plugin_name)

					# Plugin metadata
					meta = [
						["Plugin ID", pid.to_s],
						["Severity", plugin.risk_factor || "N/A"],
						["CVSS Score", plugin.cvss_base_score.to_s]
					]

					@output.table(meta, :header => false,
						:column_widths => {0 => 120, 1 => page_width - 120},
						:width => page_width) do
						cells.borders = [:top, :bottom, :left, :right]
						column(0).style(:font_style => :bold, :background_color => 'F5F5F5')
					end

					text "\n"

					if plugin.description
						definition "Description", plugin.description.gsub(/[ ]{2,}/, " ")
					end

					if plugin.solution
						definition "Solution", plugin.solution
					end

					text "\n"

					# Affected hosts table
					host_headers = ["IP Address", "FQDN", "Operating System", "Port"]
					host_widths = {0 => 100, 1 => 130, 2 => (page_width - 100 - 130 - 50), 3 => 50}

					host_data = []
					items.each do |item|
						host = Host.find_by(:id => item.host_id)
						next if host.nil?

						host_data << [
							host.ip || "N/A",
							host.fqdn || "N/A",
							host.os || "N/A",
							item.port.to_s
						]
					end

					host_data.uniq!
					host_data.sort_by! { |row| row[0] }

					@output.table([host_headers] + host_data, :header => true, :column_widths => host_widths,
						:width => page_width, :row_colors => ['ffffff', 'E5E5E5']) do
						row(0).style(:font_style => :bold, :background_color => 'D0D0D0')
						cells.borders = [:top, :bottom, :left, :right]
					end

					text "\n"

					@output.start_new_page if idx != active_plugins.size - 1
				end

				@output.number_pages "<page> of <total>", :at => [@output.bounds.right - 75, 0], :width => 150, :page_filter => :all
			end
		end
	end
end
