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
		module SharesTemplateHelper

			# Returns the number of hosts with anonymous FTP enabled.
			#
			# @return [Integer] count of anonymous FTP findings, or 0 if the plugin is not present
			def anon_ftp_count
				begin
					return Item.where(:plugin_id => Plugin.where(:plugin_name => "Anonymous FTP Enabled").first.id).count
				rescue NoMethodError
					return 0
				end
			end

			# Renders a PDF section listing each host with anonymous FTP enabled,
			# including the plugin output details.
			#
			# @return [void]
			def anon_ftp_section

				if anon_ftp_count() <= 0
					return
				end

				heading2 "Anonymous FTP Detection"

				findings =  Item.where(:plugin_id => Plugin.where(:plugin_name => "Anonymous FTP Enabled").first.id)

				findings.each do |finding|
					host = Host.find_by(:id => finding.host_id)

					host_string = "#{host.name}"
					host_string << " (#{host.fqdn})" if !host.fqdn.nil?

					text "Host", :style => :bold
					text host_string

					text "\n"

					text "Plugin Output", :style => :bold
					text finding.plugin_output

					text "\n"
				end
			end

			# Name of the Nessus plugin that reports SMB shares readable without
			# privileges.
			SMB_SHARES_PLUGIN_NAME = "Microsoft Windows SMB Shares Unprivileged Access"

			# Queries for items of the "Microsoft Windows SMB Shares Unprivileged Access" plugin.
			#
			# @return [ActiveRecord::Relation] the plugin's findings (none when the
			#   plugin is not in the database)
			def anon_smb_query
				Item.where(:plugin_id => Plugin.where(:plugin_name => SMB_SHARES_PLUGIN_NAME).select(:id))
			end

			# The user name the scan logged in to SMB with on each host, from the
			# smb-login-used host property ("DOMAIN\\user" or "user").
			#
			# @param host_ids [Array<Integer>]
			#
			# @return [Hash{Integer => String}] host ID => user name, only for hosts
			#   where it is known and not blank
			def smb_scan_logins host_ids
				HostProperty.where(:host_id => host_ids, :name => "smb-login-used").pluck(:host_id, :value).each_with_object({}) do |(host_id, value), logins|
					user = value.to_s.split("\\").last.to_s.strip
					logins[host_id] = user unless user.empty?
				end
			end

			# SMB share findings that show anonymous access.
			#
			# A finding is left out only when its output says the shares were
			# accessed as the user the scan itself logged in with on that host.
			# When the scan's login is unknown the finding is kept, since nothing
			# shows the access needed credentials.
			#
			# @return [Array<Item>] with their hosts loaded
			def anon_smb_findings
				findings = anon_smb_query.includes(:host).order(:id).to_a
				logins = smb_scan_logins(findings.map(&:host_id).uniq)

				findings.reject do |finding|
					login = logins[finding.host_id]
					!login.nil? && finding.plugin_output.to_s.include?("The following shares can be accessed as #{login}")
				end
			end

			# Returns the number of truly anonymous (non-authenticated user) SMB
			# share findings. Findings attributed to the authenticated scan user
			# are excluded.
			#
			# @return [Integer]
			def anon_smb_count
				anon_smb_findings.size
			end

			# Renders a PDF section listing each host with anonymous SMB share access,
			# excluding findings attributed to the authenticated scan user.
			#
			# @return [void]
			def anon_smb_section
				findings = anon_smb_findings
				return if findings.empty?

				heading2 "Anonymous SMB Share Detection"

				findings.each do |finding|
					host = finding.host

					if host.nil?
						host_string = "Unknown host"
					else
						host_string = "#{host.name}"
						host_string << " (#{host.fqdn})" if !host.fqdn.nil?
					end

					text "Host", :style => :bold
					text host_string

					text "\n"

					text "Plugin Output", :style => :bold
					text finding.plugin_output.to_s

					text "\n"
				end
			end

			# Renders the summary section for anonymous FTP and SMB share findings,
			# including descriptive narrative text and an "Other Findings of Interest" heading.
			#
			# @return [void]
			def shares_section
				poor_count = 0

				anon_ftp_text = String.new
				anon_smb_text = String.new

				v_anon_smb_count = 0
				v_anon_ftp_count = 0

				begin
					v_anon_ftp_count = anon_ftp_count()
				rescue Exception => e
				end

				begin
					v_anon_smb_count = anon_smb_count()
				rescue Exception => e
				end

				if v_anon_ftp_count > 1
					anon_ftp_text = "Anonymous FTP was detected as being enabled on #{anon_ftp_count} network nodes. Anonymous FTP allows anyone to access files stored on the FTP server, depending on the server's configuration also write files. "
					poor_count = poor_count + 1
				elsif v_anon_ftp_count == 1
					anon_ftp_text = "Anonymous FTP was detected as being enabled on #{anon_ftp_count} network node. Anonymous FTP allows anyone to access files stored on the FTP server, depending on the server's configuration also write files. "
					poor_count = poor_count + 1
				end

				if v_anon_smb_count > 1
					anon_smb_text = "Anonymous SMB shares were detected on #{anon_smb_count} network nodes. These shares also were found to have read and write access enabled. "
					poor_count = poor_count + 1
				elsif v_anon_smb_count == 1
					anon_smb_text = "Anonymous SMB shares were detected on #{anon_smb_count} network node. These shares also were found to have read and write access enabled. "
					poor_count = poor_count + 1
				end

				anonymous_access_text = "Allowing anonymous access to a file server can lead to information disclosures and other security violations. Each instance should be evaluated and removed or noted in the network's security policy.\n"

				heading1 "Other Findings of Interest" if poor_count > 0

				#Anon ftp/smb + clear text
				@output.text anon_ftp_text + anon_smb_text + anonymous_access_text if v_anon_ftp_count > 0 || v_anon_smb_count > 0
				@output.text "\n"
				@output.text "\n"
			end

			# Renders the appendix sections for anonymous FTP and anonymous SMB share findings.
			#
			# @return [void]
			def shares_appendix_section
				anon_ftp_section
				anon_smb_section
			end

			# Checks whether there are any anonymous FTP or anonymous SMB share findings.
			#
			# @return [Boolean] true if at least one anonymous FTP or SMB finding exists
			def shares_section_has_findings?
				poor_count = 0

				anon_ftp_text = String.new
				anon_smb_text = String.new

				v_anon_smb_count = 0
				v_anon_ftp_count = 0

				begin
					v_anon_ftp_count = anon_ftp_count()
				rescue Exception => e
				end

				begin
					v_anon_smb_count = anon_smb_count()
				rescue Exception => e
				end

				if v_anon_ftp_count >= 1
					poor_count = poor_count + 1
				end

				if v_anon_smb_count >= 1
					poor_count = poor_count + 1
				end

				if poor_count >= 1
					return true
				else
					return false
				end
			end
		end
	end
end
