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
			# Report text about the hosts' operating systems: the narratives of the OS
			# charts and the unsupported operating system advisories.
			module Narrative
				# Generates descriptive text for the Windows Server OS distribution graph
				#
				# Calculates per-version percentages and appends unsupported OS warnings
				# when legacy versions (NT, 2000) are detected.
				#
				# @deprecated
				# @return [String] narrative text describing Windows Server OS distribution
				def windows_os_graph_text
					counts = windows_server_os_counts
					total = counts.values.sum
					names = WINDOWS_SERVER_OS_BUCKETS.to_h { |label, _scope, name| [label, name] }

					text = "This graph shows the percentage of the different Microsoft Windows based operating systems " +
					"found on the #{Report.title} network.\n\n"

					counts.each do |label, count|
						percent = (count.to_f / total * 100).round.to_i
						name = names.fetch(label, "another version of Windows")
						text << "#{percent}% (#{count}) of the network is #{name}.\n"
					end

					text << "\n\n" << unsupported_os_windows if counts.key?("NT") || counts.key?("2000")

					return text
				end

				# Generates descriptive text for the Windows client OS distribution graph
				#
				# Calculates per-version percentages for client Windows editions
				# (XP, Vista, 7, 8, 10, 11).
				#
				# @return [String] narrative text describing Windows client OS distribution
				def windows_client_os_graph_text
					counts = windows_client_os_counts
					total = counts.values.sum
					names = WINDOWS_CLIENT_OS_BUCKETS.to_h { |label, _scope, name| [label, name] }

					text = "This graph shows the percentage of the different Microsoft Windows based operating systems " +
					"found on the #{Report.title} network.\n\n"

					# @TODO this should be a table sorted by %
					counts.each do |label, count|
						percent = (count.to_f / total.to_f) * 100
						text << "#{percent.round.to_i}% (#{count}) of the network is #{names[label]}.\n" if percent > 0
					end

					return text
				end

				# Generates a full narrative describing all unsupported operating systems found
				#
				# Combines output from unsupported OS checks for Windows, AIX, FreeBSD,
				# and Debian into a single report-ready text block.
				#
				# @deprecated
				# @return [String, nil] descriptive text of unsupported OSes, or nil if none found
				def unsupported_os_text
					if !unsupported_os?
						return nil
					end

					aix_text = unsupported_os_aix
					win_text = unsupported_os_windows
					freebsd_text = unsupported_os_freebsd
					debian_text = unsupported_os_debian

					unsupported_os_text = "Several unsupported operating systems were discovered on the network. " +
					"These operating systems are no longer updated by the specific vendor. These operating systems should be " +
					"updated and replaced as soon as possible. If possible, disconnected from the network until updated.\n\n"

					unsupported_os_text << "#{win_text}" if win_text != ""
					unsupported_os_text << "#{aix_text}" if aix_text != ""
					unsupported_os_text << "#{freebsd_text}" if freebsd_text != ""
					unsupported_os_text << "#{debian_text}" if debian_text != ""

					return unsupported_os_text
				end

				# Generates text describing all unsupported Microsoft Windows versions found
				#
				# Checks for Windows 95, 98, ME, NT, 2000, XP, 2003, 7, Server 2008,
				# and Server 2012, returning end-of-life advisory text for each detected version.
				#
				# @deprecated
				# @return [String] advisory text for each unsupported Windows version, or empty string if none
				def unsupported_os_windows
					win_95_text = String.new
					win_98_text = String.new
					win_me_text = String.new
					win_nt_text = String.new
					win_2000_text = String.new
					win_xp_text = String.new
					win_2003_text = String.new
					win_7_text = String.new
					win_2008_text = String.new
					win_2012_text = String.new

					win_95 = Host.os_windows_95
					win_98 = Host.os_windows_98
					win_me = Host.os_windows_me
					win_nt = Plugin.where(:plugin_name => "Microsoft Windows NT 4.0 Unsupported Installation Detection")
					win_2000 = Plugin.where(:plugin_name => "Microsoft Windows 2000 Unsupported Installation Detection")
					win_xp = Plugin.where(:plugin_name => "Microsoft Windows XP Unsupported Installation Detection")
					win_2003 = Plugin.where(:plugin_name => "Microsoft Windows Server 2003 Unsupported Installation Detection")
					win_7 = Host.os_windows_7
					win_2008 = Host.os_windows_2k8
					win_2012 = Host.os_windows_2k12
					win_2012_plugin = Plugin.where(:id => 192813)

					#Host.os_windows.not_os_windows_7.not_os_windows_2008.not_os_windows_vista.not_os_windows_2003.not_os_windows_xp

					win_95_text = "Windows 95 is an unsupported operating system; Microsoft has stopped support as of December 2001. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_95.size >= 1

					win_98_text = "Windows 98 is an unsupported operating system; Microsoft has stopped support as of July 2006. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_98.size >= 1

					win_me_text = "Windows Millennium is an unsupported operating system; Microsoft has stopped support as of July 2006. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_me.size >= 1

					win_nt_text = "Windows NT is an unsupported operating system; Microsoft has stopped support as of December 2004. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_nt.size >= 1

					win_2000_text = "Windows 2000 is an unsupported operating system; Microsoft has stopped support as of July 2010. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_2000.size >= 1

					win_xp_text = "Windows XP is an unsupported operating system; Microsoft has stopped support as of April 2014. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_xp.size >= 1

					win_2003_text = "Windows 2003 is an unsupported operating system; Microsoft has stopped support as of July 2015. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_2003.size >= 1

					win_7_text = "Windows 7 is an unsupported operating system; Microsoft has stopped support as of January 2020. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_7.size >= 1

					win_2008_text = "Windows Server 2008 is an unsupported operating system; Microsoft has stopped support as of January 2020. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_2008.size >= 1

					win_2012_text = "Windows Server 2012 is an unsupported operating system; Microsoft has stopped support as of October 2023. " +
					"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n" if win_2012.size >= 1 || win_2012_plugin.size >= 1

					smb_text = unsupported_windows_by_smb.map do |release|
						"#{release[:hosts].size} host#{'s' if release[:hosts].size != 1} reported Windows version #{release[:version]} over SMB, " +
						"which is #{release[:label]}; Microsoft has stopped support for these releases as of #{release[:eol]}. " +
						"Please see https://learn.microsoft.com/en-us/lifecycle/ for more information.\n\n"
					end.join

					return "#{win_95_text}#{win_98_text}#{win_me_text}#{win_nt_text}#{win_2000_text}#{win_xp_text}#{win_2003_text}#{win_7_text}#{win_2008_text}#{win_2012_text}#{smb_text}"
				end

				# Generates text describing unsupported AIX versions found on the network
				#
				# Detects AIX 5.x hosts, which reached end of support in April 2011.
				#
				# @deprecated
				# @return [String] advisory text for unsupported AIX, or empty string if none
				def unsupported_os_aix
					text = String.new
					aix = Host.os_aix.os_confident.where("OS LIKE 'AIX 5.%'")

					text = "AIX 5.x is an unsupported operating system since IBM has stopped support as of April 2011. " +
					"Please see https://www.ibm.com/support/pages/aix-support-lifecycle-information for more information " +
					"about obtaining a newer supported version.\n\n" if aix.size >= 1

					return text
				end

				# Generates text describing unsupported FreeBSD versions found on the network
				#
				# Detects FreeBSD 5.x hosts, which reached end of support in May 2008.
				#
				# @deprecated
				# @return [String] advisory text for unsupported FreeBSD, or empty string if none
				def unsupported_os_freebsd
					text = String.new
					freebsd = Host.os_freebsd.os_confident.where("OS LIKE 'FreeBSD 5.%'")

					text = "FreeBSD 5 support ended on 2008-05-31. For more information, " +
					"see: https://www.freebsd.org/security/\n\n" if freebsd.size >= 1

					return text
				end

				# Generates text describing unsupported Debian versions found on the network
				#
				# Detects Debian 8 (Jessie) via plugin 201420, which lost security support in June 2020.
				#
				# @return [String] advisory text for unsupported Debian, or empty string if none
				def unsupported_os_debian
					text = String.new
					debian_8 = Plugin.where(:id => 201420)

					text = "Debian 8 (Jessie) is an unsupported operating system; Debian has stopped security support as of June 2020. " +
					"Please see https://wiki.debian.org/LTS for more information.\n\n" if debian_8.size >= 1

					return text
				end

				# Generates descriptive text for the non-Windows OS distribution graph
				#
				# Calculates per-OS percentages for Linux, AIX, FreeBSD, VMware, and others,
				# and appends unsupported OS warnings when applicable.
				#
				# @deprecated
				# @return [String] narrative text describing non-Windows OS distribution
				def other_os_graph_text
					text = "This graph shows the percentage of the different Non-Windows based operating systems " +
					"found on the #{Report.title} network.\n\n"

					counts = other_os_counts
					total = counts.values.sum

					#todo add other os's here
					[["Linux", "Linux"], ["AIX", "AIX"], ["FreeBSD", "FreeBSD"], ["VMware", "VMware"]].each do |label, name|
						percent = (counts[label].to_f / total.to_f) * 100
						text << "#{percent.to_i}% of the non-windows network are running an #{name} based operating system. " if percent >= 1
					end

					text << "\n\n"<< unsupported_os_aix if counts["AIX"] > 0
					text << "\n\n" << unsupported_os_freebsd if counts["FreeBSD"] > 0

					return text
				end
			end

			extend Narrative
		end
	end
end
