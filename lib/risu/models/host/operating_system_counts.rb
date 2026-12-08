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
			# Windows server versions shown in the Windows OS chart, in the order a
			# host is matched: each host is counted in the first one it matches.
			WINDOWS_SERVER_OS_BUCKETS = [
				["NT", :os_windows_nt, "Windows NT"],
				["2000", :os_windows_2k, "Windows 2000"],
				["Server 2003", :os_windows_2k3, "Windows Server 2003"],
				["Server 2008", :os_windows_2k8, "Windows Server 2008"],
				["Server 2012", :os_windows_2k12, "Windows Server 2012"],
				["Server 2019", :os_windows_2k19, "Windows Server 2019"]
			].freeze

			# Windows client versions, which have their own chart.
			WINDOWS_CLIENT_OS_SCOPES = [:os_windows_xp, :os_windows_vista, :os_windows_7, :os_windows_8, :os_windows_10, :os_windows_11].freeze

			# Host counts by operating system: the data behind the OS charts and the
			# unsupported OS checks.
			module OperatingSystemCounts
				# Number of hosts per Windows server version, the data behind the
				# Windows OS chart and its narrative.
				#
				# Each host is counted once: in the first WINDOWS_SERVER_OS_BUCKETS
				# entry it matches, otherwise in "Other Windows" unless it is a
				# Windows client version.
				#
				# @return [Hash{String => Integer}] chart label => host count, for
				#   versions with at least one host, in WINDOWS_SERVER_OS_BUCKETS order
				def windows_server_os_counts
					assigned = Set.new
					counts = {}

					WINDOWS_SERVER_OS_BUCKETS.each do |label, scope, _name|
						ids = Host.public_send(scope).pluck(:id).reject { |id| assigned.include?(id) }
						assigned.merge(ids)
						counts[label] = ids.size
					end

					clients = WINDOWS_CLIENT_OS_SCOPES.flat_map { |scope| Host.public_send(scope).pluck(:id) }
					# Server 2019 hosts are already in their bucket (assigned); a
					# low-confidence 2019 guess is "Other Windows" like any other guess.
					other = Host.os_windows.os_windows_other.pluck(:id) - assigned.to_a - clients
					counts["Other Windows"] = other.size

					counts.select { |_label, count| count > 0 }
				end

				# Checks whether there is data available to render the Windows OS graph
				#
				# @deprecated
				# @return [Boolean] true if any Windows server hosts exist
				def windows_os_graph_has_data?
					windows_server_os_counts.any?
				end

				# Checks whether there is data available to render the Windows client OS graph
				#
				# @return [Boolean] true if any Windows client OS hosts exist
				def windows_client_os_graph_has_data?
					xp = Host.os_windows_xp.to_a.size
					vista = Host.os_windows_vista.to_a.size
					w7 = Host.os_windows_7.to_a.size
					w8 = Host.os_windows_8.to_a.size
					w10 = Host.os_windows_10.to_a.size
					w11 = Host.os_windows_11.to_a.size

					if xp == 0 && vista == 0 && w7 == 0 && w8 == 0 && w10 ==0 && w11 == 0
						return false
					else
						return true
					end
				end

				# Checks whether there is data available to render the non-Windows OS graph
				#
				# @deprecated
				# @return [Boolean] true if any non-Windows OS hosts exist
				def other_os_graph_has_data?
					linux = Host.os_linux.to_a.size
					osx = Host.os_osx.to_a.size
					freebsd = Host.os_freebsd.to_a.size
					netbsd = Host.os_netbsd.to_a.size
					cisco = Host.os_cisco.to_a.size
					vxworks = Host.os_vxworks.to_a.size
					esx = Host.os_vmware_esx.to_a.size
					aix = Host.os_aix.to_a.size
					other = Host.os_other.to_a.size

					if linux == 0 &&
						osx == 0 &&
						freebsd == 0 &&
						netbsd == 0 &&
						cisco == 0 &&
						vxworks == 0 &&
						esx == 0 &&
						aix == 0 &&
						other == 0
						return false
					else
						return true
					end
				end

				# Determines whether any unsupported operating systems exist on the network
				#
				# Checks AIX, Windows, FreeBSD, and Debian for end-of-life versions.
				#
				# @return [Boolean] true if any unsupported OS is detected
				def unsupported_os?
					aix_text = unsupported_os_aix
					win_text = unsupported_os_windows
					freebsd_text = unsupported_os_freebsd
					debian_text = unsupported_os_debian

					if aix_text.empty? && win_text.empty? && freebsd_text.empty? && debian_text.empty?
						return false
					end

					return true
				end
			end

			extend OperatingSystemCounts
		end
	end
end
