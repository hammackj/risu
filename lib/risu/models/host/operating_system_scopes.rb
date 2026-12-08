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
			# Nessus rates how sure it is of a host's operating system in the
			# operating-system-conf host property (0-100). Credentialed checks,
			# SMB, MSRPC, SSH and SNMP identification score 95-100; TCP/IP stack
			# fingerprinting (SinFP, MLSinFP) scores 50-70, and -1 means Nessus
			# could not identify the OS. Below this value the OS name is a guess,
			# so the host is not counted as any specific OS version.
			OS_CONFIDENCE_THRESHOLD = 70

			# Host scopes by operating system name, and by how sure Nessus was of it.
			#
			# Scopes for specific versions skip hosts whose OS name is a low-confidence
			# guess (see OS_CONFIDENCE_THRESHOLD); os_windows_other includes them.
			module OperatingSystemScopes
				# IDs of hosts whose Nessus OS identification scored below
				# {OS_CONFIDENCE_THRESHOLD}. Hosts parsed before risu stored the
				# score have no operating-system-conf property and are not included,
				# so older databases keep their previous results. Neither are hosts
				# whose OS name was confirmed by their SMB build
				# ({OS_FROM_SMB_BUILD_PROPERTY}).
				#
				# The score is compared in Ruby rather than with a SQL CAST, which
				# is written differently in SQLite and MySQL.
				#
				# @return [Array<Integer>]
				def low_confidence_os_host_ids
					confirmed = HostProperty.where(:name => OS_FROM_SMB_BUILD_PROPERTY).pluck(:host_id).to_set

					HostProperty.where(:name => "operating-system-conf").pluck(:host_id, :value).filter_map do |host_id, value|
						next if confirmed.include?(host_id)

						score = Integer(value.to_s.strip, exception: false)
						host_id if score.nil? || score < OS_CONFIDENCE_THRESHOLD
					end.uniq
				end

				# Hosts whose OS name can be relied on: Nessus scored the
				# identification at or above {OS_CONFIDENCE_THRESHOLD}, or the
				# database has no score for the host.
				#
				# @return [ActiveRecord::Relation]
				def os_confident
					where.not(:id => low_confidence_os_host_ids)
				end

				# Hosts whose OS name is a low-confidence guess.
				#
				# @return [ActiveRecord::Relation]
				def os_low_confidence
					where(:id => low_confidence_os_host_ids)
				end

				# Queries for hosts with a Windows based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows
					where("os LIKE '%Windows%'")#.group(:os)
				end

				# Negation query for all hosts with a Windows based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows
					where("os NOT LIKE '%Windows%'")
				end

				# Queries for hosts with a Windows NT based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_nt
					os_confident.where("os LIKE '%Windows NT%'")
				end

				# Negation query for all hosts with a Windows NT based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_nt
					where("os NOT LIKE '%Windows NT%'")
				end

				# Queries for hosts with a Windows 98 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_98
					os_confident.where("os LIKE '%Windows 98%'")
				end

				# Negation query for all hosts with a Windows 98 based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_98
					where("os NOT LIKE '%Windows 98%'")
				end

				# Queries for hosts with a Windows 98 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_me
					os_confident.where("os LIKE '%Windows Millennium%'")
				end

				# Negation query for all hosts with a Windows 98 based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_me
					where("os NOT LIKE '%Windows Millennium%'")
				end

				# Queries for hosts with a Windows 95 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_95
					os_confident.where("os LIKE '%Windows 95%'")
				end

				# Negation query for all hosts with a Windows 95 based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_95
					where("os NOT LIKE '%Windows 95%'")
				end

				# Queries for hosts with a Windows 2000 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_2k
					os_confident.where("os LIKE '%Windows 2000%'")
				end

				# Negation query for all hosts with a Windows 2000 based Operating system
				#
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_2k
					where("os NOT LIKE '%Windows 2000%'")
				end

				# Queries for hosts with a Windows XP based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_xp
					os_confident.where("os LIKE '%Windows XP%' AND os NOT LIKE '%,%'")
				end

				# Negation query for all hosts with a Windows XP based Operating system
				#
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_xp
					where("os NOT LIKE '%Windows XP%'")
				end

				# Queries for hosts with a Windows Server 2003 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_2k3
					os_confident.where("os LIKE '%Windows Server 2003%' AND os NOT LIKE '%,%'")
				end

				# Negation query for all hosts with a Windows Server 2003 based Operating system
				#
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_2k3
					where("os NOT LIKE '%Windows Server 2003%'")
				end

				# Queries for hosts with a Windows Vista based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_vista
					os_confident.where("os LIKE '%Windows Vista%' AND os NOT LIKE '%,%'")
				end

				# Negation query for all hosts with a Windows Vista based Operating system
				#
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_vista
					where("os NOT LIKE '%Windows Vista%'")
				end

				# Queries for hosts with a Windows Server 2008 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_2k8
					os_confident.where("os LIKE '%Windows Server 2008%' AND os NOT LIKE '%,%'")
				end

				# Negation query for all hosts with a Windows Server 2008 based Operating system
				#
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_2k8
					where("os NOT LIKE '%Windows Server 2008%'")
				end

				# Queries for hosts with a Windows Server 2012 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_2k12
					os_confident.where("os LIKE '%Windows Server 2012%' AND os NOT LIKE '%,%'")
				end

				# Negation query for all hosts with a Windows Server 2012 based Operating system
				#
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_2k12
					where("os NOT LIKE '%Windows Server 2012%'")
				end

				# Queries for hosts with a Windows Server 2019 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_2k19
					os_confident.where("os LIKE '%Windows Server 2019%'")
				end

				# Negation query for all hosts with a Windows Server 2019 based Operating system
				#
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_2k19
					where("os NOT LIKE '%Windows Server 2019%'")
				end

				# Queries for hosts with a Windows 7 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_7
					os_confident.where("os LIKE '%Windows 7%' AND os NOT LIKE '%,%'")
				end

				# Negation query for all hosts with a Windows 7 based Operating system
				#
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_7
					where("os NOT LIKE '%Windows 7%'")
				end

				# Queries for hosts with a Windows 8 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_8
					os_confident.where("os LIKE '%Windows 8%'")
				end

				# Negation query for all hosts with a Windows 8 based Operating system
				#
				# @TODO update to use rails not syntax
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_8
					where("os NOT LIKE '%Windows 8%'")
				end

				# Queries for hosts with a Windows 10 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_10
					os_confident.where("os LIKE '%Windows 10%'")
				end

				# Negation query for all hosts with a Windows 10 based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_10
					where("os NOT LIKE '%Windows 10%'")
				end

								# Queries for hosts with a Windows 10 based Operating System
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_11
					os_confident.where("os LIKE '%Windows 11%'")
				end

				# Negation query for all hosts with a Windows 10 based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_windows_11
					where("os NOT LIKE '%Windows 11%'")
				end

				# Queries for hosts with a Windows Operating System that are not 2000,
				# XP, 2003, Vista, 2008 or 7
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_windows_other
					not_os_windows_2k12.not_os_windows_8.not_os_windows_7.not_os_windows_2k8.not_os_windows_vista.not_os_windows_2k3.not_os_windows_xp.not_os_windows_2k.not_os_windows_nt.not_os_windows_10.not_os_windows_11
						.or(os_low_confidence)
				end

				# Queries for all hosts with a Linux based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_linux
					where("os LIKE '%Linux%'")
				end

				# Negation query for all hosts with a Linux based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_linux
					where("os NOT LIKE '%Linux%'")
				end

				# Queries for all hosts with a FreeBSD based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_freebsd
					where("os LIKE '%FreeBSD%'")
				end

				# Negation query for all hosts with a FreeBSD based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_freebsd
					where("os NOT LIKE '%FreeBSD%'")
				end

				# Queries for all hosts with a NetBSD based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_netbsd
					where("os LIKE '%NetBsd%'")
				end

				# Negation query for all hosts with a NETbsd based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_netbsd
					where("os NOT LIKE '%NetBsd%'")
				end

				# Queries for all hosts with a Cisco IOS based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_cisco
					where("os LIKE '%CISCO%'")
				end

				# Negation query for all hosts with a Cisco based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_cisco
					where("os NOT LIKE '%CISCO%'")
				end

				# Queries for all hosts with a VXWorks based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_vxworks
					where("os LIKE '%VxWorks%'")
				end

				# Negation query for all hosts with a VXWorks based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_vxworks
					where("os NOT LIKE '%VxWorks%'")
				end

				# Queries for all hosts with a VMware ESX based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_vmware_esx
					where("os LIKE '%VMware ESX%'")
				end

				# Negation query for all hosts with a VMware ESX based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_vmware_esx
					where("os NOT LIKE '%VMware ESX%'")
				end

				# Queries for all hosts with a Mac OSX based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_osx
					where("os LIKE '%Mac OS X%'")
				end

				# Negation query for all hosts with a Mac OSX based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_osx
					where("os NOT LIKE '%Mac OS X%'")
				end

				# Queries for all hosts with an AIX based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_aix
					where("os LIKE '%AIX%'")
				end

				# Negation query for all hosts with an AIX based Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def not_os_aix
					where("os NOT LIKE '%AIX%'")
				end

				# Queries for all hosts with a Unknown Operating system
				#
				# @return [ActiveRecord::Relation] with the query results
				def os_other
					not_os_osx.not_os_linux.not_os_netbsd.not_os_freebsd.not_os_cisco.not_os_vxworks.not_os_vmware_esx.not_os_windows.not_os_aix
				end
			end

			extend OperatingSystemScopes
		end
	end
end
