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

		# Host Model
		class Host < ActiveRecord::Base
			belongs_to :report
			has_many :items
			has_many :patches
			has_many :host_properties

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

			# Nessus rates how sure it is of a host's operating system in the
			# operating-system-conf host property (0-100). Credentialed checks,
			# SMB, MSRPC, SSH and SNMP identification score 95-100; TCP/IP stack
			# fingerprinting (SinFP, MLSinFP) scores 50-70, and -1 means Nessus
			# could not identify the OS. Below this value the OS name is a guess,
			# so the host is not counted as any specific OS version.
			OS_CONFIDENCE_THRESHOLD = 70

			# Nessus plugin 10785 (SMB NativeLanManager / NTLMSSP information
			# disclosure). Its output carries the Windows "Product Version", which
			# is read from the SMB handshake rather than guessed from the TCP/IP
			# stack.
			SMB_OS_INFO_PLUGIN_ID = 10785

			# Windows NT versions that are out of support, as reported in the SMB
			# Product Version, with the releases that share each version. The SMB
			# version alone does not say whether a host is a client or a server,
			# so both are named, and the end of support given is the later
			# (server) date. Windows 10, 11 and Server 2016 and later all report
			# 10.0 and are told apart by build, so they are not listed.
			UNSUPPORTED_WINDOWS_NT_VERSIONS = {
				"5.0" => { :label => "Windows 2000", :eol => "July 2010" },
				"5.1" => { :label => "Windows XP", :eol => "April 2014" },
				"5.2" => { :label => "Windows XP x64 / Server 2003", :eol => "July 2015" },
				"6.0" => { :label => "Windows Vista / Server 2008", :eol => "January 2020" },
				"6.1" => { :label => "Windows 7 / Server 2008 R2", :eol => "January 2020" },
				"6.2" => { :label => "Windows 8 / Server 2012", :eol => "October 2023" },
				"6.3" => { :label => "Windows 8.1 / Server 2012 R2", :eol => "October 2023" }
			}.each_value(&:freeze).freeze

			# Scopes that place a host in one specific Windows version. A host
			# found by one of these is not also reported from its SMB version.
			WINDOWS_VERSION_SCOPES = [
				:os_windows_nt, :os_windows_95, :os_windows_98, :os_windows_me, :os_windows_2k,
				:os_windows_xp, :os_windows_2k3, :os_windows_vista, :os_windows_2k8, :os_windows_2k12,
				:os_windows_2k19, :os_windows_7, :os_windows_8, :os_windows_10, :os_windows_11
			].freeze

			# Windows 10, 11 and Server 2016 and later all report NT version 10.0
			# over SMB and are told apart by build. Builds that only ever shipped
			# as one product are listed here with that product's name. Builds
			# shared by a client and a server release are left out, because the
			# build alone cannot say which one a host runs: 14393 (Windows 10 1607
			# / Server 2016), 16299, 17134, 18362, 18363, 19041 and 19042 (Windows
			# 10 and the matching Server semi-annual releases), 17763 (Windows 10
			# 1809 / Server 2019) and 26100 (Windows 11 24H2 / Server 2025).
			WINDOWS_NT10_BUILD_PRODUCTS = {
				10240 => "Microsoft Windows 10",
				10586 => "Microsoft Windows 10",
				15063 => "Microsoft Windows 10",
				19043 => "Microsoft Windows 10",
				19044 => "Microsoft Windows 10",
				19045 => "Microsoft Windows 10",
				20348 => "Microsoft Windows Server 2022",
				22000 => "Microsoft Windows 11",
				22621 => "Microsoft Windows 11",
				22631 => "Microsoft Windows 11",
				25398 => "Microsoft Windows Server 23H2",
				26200 => "Microsoft Windows 11"
			}.freeze

			# Host property risu adds when a host's OS name was confirmed or
			# corrected from its SMB build ({WINDOWS_NT10_BUILD_PRODUCTS}). Its
			# value is the SMB Product Version. Nessus's own OS name stays in the
			# operating-system property.
			OS_FROM_SMB_BUILD_PROPERTY = "risu-os-from-smb-build"

			# Nessus plugins that report an unsupported Windows release directly.
			# A host one of them flags is already listed in the unsupported OS
			# reports, so it is not also reported from its SMB version.
			UNSUPPORTED_WINDOWS_PLUGIN_IDS = [192782, 192813].freeze
			UNSUPPORTED_WINDOWS_PLUGIN_NAMES = [
				"Microsoft Windows NT 4.0 Unsupported Installation Detection",
				"Microsoft Windows 2000 Unsupported Installation Detection",
				"Microsoft Windows XP Unsupported Installation Detection",
				"Microsoft Windows Server 2003 Unsupported Installation Detection",
				"Microsoft Windows 8 Unsupported Installation Detection",
				"Microsoft Windows Server 2008 Unsupported Version Detection"
			].freeze

			class << self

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

				# Hosts without a specific Windows version from their OS name whose
				# SMB Product Version is an unsupported Windows release, grouped by
				# that release.
				#
				# Covers hosts the OS name could not place: Nessus gave several
				# possible operating systems, or a single low-confidence guess.
				# Hosts flagged by one of the {UNSUPPORTED_WINDOWS_PLUGIN_IDS} or
				# {UNSUPPORTED_WINDOWS_PLUGIN_NAMES} plugins are left out, since the
				# reports already list them.
				#
				# @return [Array<Hash>] one entry per release found, in
				#   {UNSUPPORTED_WINDOWS_NT_VERSIONS} order, each with :version
				#   (e.g. "6.3"), :label, :eol and :hosts; empty when there are none
				def unsupported_windows_by_smb
					placed = WINDOWS_VERSION_SCOPES.flat_map { |scope| send(scope).pluck(:id) }.to_set
					unsupported_plugin_ids = UNSUPPORTED_WINDOWS_PLUGIN_IDS | Plugin.where(:plugin_name => UNSUPPORTED_WINDOWS_PLUGIN_NAMES).pluck(:id)
					placed.merge(Item.where(:plugin_id => unsupported_plugin_ids).distinct.pluck(:host_id))
					groups = Hash.new { |hash, key| hash[key] = [] }

					Host.where(:id => Item.where(:plugin_id => SMB_OS_INFO_PLUGIN_ID).select(:host_id)).order(:id).each do |host|
						next if placed.include?(host.id)

						# Windows reports its build number (e.g. 6.1.7601). Samba and
						# macOS SMB servers report a fixed 6.1.0, so a version without
						# a non-zero build is not Windows.
						major, minor, build = host.smb_windows_version.to_s.split(".").map(&:to_i)
						next if build.nil? || build.zero?

						version = "#{major}.#{minor}"
						groups[version] << host if UNSUPPORTED_WINDOWS_NT_VERSIONS.key?(version)
					end

					UNSUPPORTED_WINDOWS_NT_VERSIONS.filter_map do |version, release|
						{ :version => version, :hosts => groups[version] }.merge(release) if groups.key?(version)
					end
				end

				# The Windows product an SMB Product Version proves, or nil.
				#
				# @param version [String, nil] e.g. "10.0.20348"
				# @return [String, nil] e.g. "Microsoft Windows Server 2022"; nil for
				#   versions other than 10.0, unknown builds and builds shared by a
				#   client and a server release
				def windows_product_for_smb_version(version)
					major, minor, build = version.to_s.split(".").map { |part| Integer(part, 10, exception: false) }
					return nil unless major == 10 && minor == 0 && build

					WINDOWS_NT10_BUILD_PRODUCTS[build]
				end

				# Applies {#apply_smb_windows_build!} to every host that reported a
				# Windows version over SMB, for databases parsed before risu did this
				# during the import.
				#
				# @return [Integer] the number of hosts whose OS name was changed
				def apply_smb_windows_builds!
					where(:id => Item.where(:plugin_id => SMB_OS_INFO_PLUGIN_ID).select(:host_id)).to_a.count(&:apply_smb_windows_build!)
				end

				# Hosts with an IP address, in numeric address order: IPv4 hosts
				# first, then IPv6, then any whose address cannot be parsed (by
				# their text).
				#
				# @return [Array<Host>]
				def sorted
					Host.where.not(:ip => nil).to_a.sort_by { |host| ip_sort_key(host.ip, host.id) }
				end

				# Sort key that gives a total order over IPv4, IPv6 and unparsable
				# addresses. IPAddr itself cannot compare addresses of different
				# families.
				#
				# @param ip [String] the address text
				# @param tiebreak [Integer, nil] orders hosts with the same address
				#
				# @return [Array]
				def ip_sort_key ip, tiebreak = nil
					address = IPAddr.new(ip.to_s.strip)
					[address.ipv4? ? 0 : 1, address.to_i, ip.to_s, tiebreak.to_i]
				rescue IPAddr::Error
					[2, 0, ip.to_s, tiebreak.to_i]
				end

				# Generates a list of hosts from the database
				#
				# @return [String] of hosts \n delimited
				def ip_list
					ips = Array.new
					hosts = Host.where("ip is not NULL").order("ip").to_a

					hosts.each do |host|
						ips << host.ip if !host.ip.nil?
					end

					ips.join("\n")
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

				# Generates a pie chart showing authenticated vs unauthenticated scan coverage
				#
				# @return [StringIO] Object containing the generated PNG image
				def auth_coverage_graph
					g = Gruff::Pie.new(GRAPH_WIDTH)
					g.title = "Scan Authentication Coverage"
					g.sort = false
					g.theme = {
						:colors => Risu::ALT_GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					auth_coverage_graph_data.each { |label, value| g.data(label, value) }

					image = g.to_image
					image.format = 'png'
					StringIO.new(image.to_blob)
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

				# @deprecated
				#
				# @return [StringIO] Binary image object of the results
				def top_vuln_graph(limit=10)
					g = Gruff::Bar.new(GRAPH_WIDTH)
					g.title = sprintf "Top 10 Hosts with Notable Findings Count"
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					Item.risks_by_host(limit).to_a.each do |item|
						ip = Host.find_by(:id => item.host_id).name
						count = Item.where(:host_id => item.host_id).where(:severity => 4).size

						if count > 0
							g.data(ip, count)
						end
					end

					image = g.to_image
					image.format = 'png'

					#puts image.inspect
					#puts image.methods

                                        StringIO.new(image.to_blob)
                    end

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

				# Graphs the percentage of other "non Windows" Operating Systems
				#
				# @deprecated
				# @return [StringIO] Binary image object of the results
				def other_os_graph
					g = Gruff::Pie.new(GRAPH_WIDTH)
					g.title = "Other Operating Systems Percentage"
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::ALT_GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					linux = Host.os_linux.to_a.size
					osx = Host.os_osx.to_a.size
					freebsd = Host.os_freebsd.to_a.size
					netbsd = Host.os_netbsd.to_a.size
					cisco = Host.os_cisco.to_a.size
					vxworks = Host.os_vxworks.to_a.size
					esx = Host.os_vmware_esx.to_a.size
					aix = Host.os_aix.to_a.size
					other = Host.os_other.to_a.size

					g.data("Linux", linux) unless linux == 0
					g.data("OSX", osx) unless osx == 0
					g.data("FreeBSD", freebsd) unless freebsd == 0
					g.data("NetBSD", netbsd) unless netbsd == 0
					g.data("Cisco IOS", cisco) unless cisco == 0
					g.data("VxWorks", vxworks) unless vxworks == 0
					g.data("VMware", esx) unless esx == 0
					g.data("AIX", aix) unless aix == 0
					g.data("Other", other) unless other == 0

					#Creates very odd graphs
					#Host.os_other.each do |host|
					# g.data(host.os, Host.where(:os => host.os).size) unless host.os.nil?
					#end

					image = g.to_image
					image.format = 'png'

					#puts image.inspect
					#puts image.methods

                                        StringIO.new(image.to_blob)
                        end

				# Graphs the percentage of Windows Operating Systems
				# @deprecated
				#
				# @return [StringIO] Binary image object of the results
				def windows_os_graph
					g = Gruff::Pie.new(GRAPH_WIDTH)
					g.title = "Windows Operating Systems By Percentage"
					#g.sort = false
					#g.marker_count = 1
					g.theme = {
						:colors => Risu::ALT_GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					windows_server_os_counts.each { |label, count| g.data(label, count) }

					image = g.to_image
					image.format = 'png'

					#puts image.inspect
					#puts image.methods

          StringIO.new(image.to_blob)
        end

				# Graphs the percentage of Windows Operating Systems
				# @deprecated
				#
				# @return [StringIO] Binary image object of the results
				def windows_client_os_graph
					g = Gruff::Pie.new(GRAPH_WIDTH)
					g.title = "Windows Client OS By Percentage"
					g.sort = false
					g.marker_count = 1
					g.theme = {
						:colors => Risu::ALT_GRAPH_COLORS,
						:background_colors => %w(white white)
					}

					xp = Host.os_windows_xp.to_a.size
					vista = Host.os_windows_vista.to_a.size
					w7 = Host.os_windows_7.to_a.size
					w8 = Host.os_windows_8.to_a.size
					w10 = Host.os_windows_10.to_a.size
					w11 = Host.os_windows_11.to_a.size

					g.data("XP", xp) if xp >= 1
					g.data("Vista", vista) if vista >= 1
					g.data("7", w7) if w7 >= 1
					g.data("8", w8) if w8 >= 1
					g.data("10", w10) if w10 >= 1
					g.data("11", w11) if w11 >= 1

					image = g.to_image
					image.format = 'png'

					#puts image.inspect
					#puts image.methods

					StringIO.new(image.to_blob)
				end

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
					xp = Host.os_windows_xp.to_a.size
					vista = Host.os_windows_vista.to_a.size
					w7 = Host.os_windows_7.to_a.size
					w8 = Host.os_windows_8.to_a.size
					w10 = Host.os_windows_10.to_a.size
					w11 = Host.os_windows_11.to_a.size

					windows_os_count = xp + vista + w7 + w8 + w10 + w11

					xp_percent = (xp.to_f / windows_os_count.to_f) * 100
					vista_percent = (vista.to_f / windows_os_count.to_f) * 100
					w7_percent = (w7.to_f / windows_os_count.to_f) * 100
					w8_percent = (w8.to_f / windows_os_count.to_f) * 100
					w10_percent = (w10.to_f / windows_os_count.to_f) * 100
					w11_percent = (w11.to_f / windows_os_count.to_f) * 100


					text = "This graph shows the percentage of the different Microsoft Windows based operating systems " +
					"found on the #{Report.title} network.\n\n"

					# @TODO this should be a table sorted by %
					text << "#{xp_percent.round.to_i}% (#{xp}) of the network is Windows XP.\n" if xp_percent > 0
					text << "#{vista_percent.round.to_i}% (#{vista}) of the network is Windows Vista.\n" if vista_percent > 0
					text << "#{w7_percent.round.to_i}% (#{w7}) of the network is Windows 7.\n" if w7_percent > 0
					text << "#{w8_percent.round.to_i}% (#{w8}) of the network is Windows 8.\n" if w8_percent > 0
					text << "#{w10_percent.round.to_i}% (#{w10}) of the network is Windows 10.\n" if w10_percent > 0
					text << "#{w11_percent.round.to_i}% (#{w11}) of the network is Windows 11.\n" if w11_percent > 0


					#text << "\n\n" << unsupported_os_windows if nt > 0 or w2k > 0 or xp > 0

					return text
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

					linux = Host.os_linux.to_a.size
					osx = Host.os_osx.to_a.size
					freebsd = Host.os_freebsd.to_a.size
					netbsd = Host.os_netbsd.to_a.size
					cisco = Host.os_cisco.to_a.size
					vxworks = Host.os_vxworks.to_a.size
					esx = Host.os_vmware_esx.to_a.size
					aix = Host.os_aix.to_a.size
					other = Host.os_other.to_a.size

					other_os_count = linux + osx + freebsd + netbsd + cisco + vxworks + esx + aix + other

					linux_percent = (linux.to_f / other_os_count.to_f) * 100
					aix_percent = (aix.to_f / other_os_count.to_f) * 100
					freebsd_percent = (freebsd.to_f / other_os_count.to_f) * 100
					vmware_percent = (esx.to_f / other_os_count.to_f) * 100

					#todo add other os's here

					text << "#{linux_percent.to_i}% of the non-windows network are running an Linux based operating system. " if linux_percent >= 1
					text << "#{aix_percent.to_i}% of the non-windows network are running an AIX based operating system. " if aix_percent >= 1
					text << "#{freebsd_percent.to_i}% of the non-windows network are running an FreeBSD based operating system. " if freebsd_percent >= 1
					text << "#{vmware_percent.to_i}% of the non-windows network are running an VMware based operating system. " if vmware_percent >= 1

					text << "\n\n"<< unsupported_os_aix if aix > 0
					text << "\n\n" << unsupported_os_freebsd if freebsd > 0

					return text
				end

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

			# Nessus's confidence in this host's OS identification (0-100), or nil
			# when the database has no score for it.
			#
			# @return [Integer, nil]
			def os_confidence
				value = host_properties.find_by(:name => "operating-system-conf")&.value
				Integer(value.to_s.strip, exception: false) unless value.nil?
			end

			# How Nessus identified this host's OS (e.g. "SMB", "SSH", "SinFP"),
			# or nil when not recorded.
			#
			# @return [String, nil]
			def os_method
				host_properties.find_by(:name => "operating-system-method")&.value
			end

			# Whether this host's OS name can be relied on.
			#
			# @return [Boolean] false only when Nessus scored the identification
			#   below {OS_CONFIDENCE_THRESHOLD} and the SMB build did not confirm
			#   the OS name ({OS_FROM_SMB_BUILD_PROPERTY})
			def os_confident?
				return true if host_properties.exists?(:name => OS_FROM_SMB_BUILD_PROPERTY)

				confidence = os_confidence
				confidence.nil? ? !host_properties.exists?(:name => "operating-system-conf") : confidence >= OS_CONFIDENCE_THRESHOLD
			end

			# Confirms or corrects this host's OS name from the Windows build it
			# reported over SMB.
			#
			# Nessus sometimes names a Windows server after a client release, for
			# example "Microsoft Windows 11" from a TCP/IP fingerprint, on a host
			# whose SMB Product Version is 10.0.20348 (Windows Server 2022). When
			# the build belongs to only one product
			# ({WINDOWS_NT10_BUILD_PRODUCTS}) and the OS name is blank or a
			# Windows name that does not already name that product, the OS name
			# is replaced with the product. Either way the host is marked with
			# {OS_FROM_SMB_BUILD_PROPERTY}, so it counts as confidently
			# identified. Nessus's original name stays in the operating-system
			# host property.
			#
			# Builds shared by a client and a server release, and hosts whose OS
			# name is not Windows, are left alone.
			#
			# @return [Boolean] true if the OS name was changed
			def apply_smb_windows_build!
				version = smb_windows_version
				product = Host.windows_product_for_smb_version(version)
				return false if product.nil?

				current = os.to_s.strip
				return false unless current.empty? || current =~ /windows/i

				# A single OS name that already names the product is kept, since it
				# is usually more specific (e.g. "Microsoft Windows 11 Enterprise").
				# Several possible OS names are separated by commas.
				matches = !current.include?(",") && current.downcase.include?(product.delete_prefix("Microsoft ").downcase)

				transaction do
					update_columns(:os => product) unless matches

					property = host_properties.find_or_initialize_by(:name => OS_FROM_SMB_BUILD_PROPERTY)
					property.update!(:value => version)
				end

				!matches
			end

			# The Windows Product Version this host reported over SMB, e.g.
			# "6.3.9600", from plugin {SMB_OS_INFO_PLUGIN_ID}.
			#
			# @return [String, nil]
			def smb_windows_version
				items.where(:plugin_id => SMB_OS_INFO_PLUGIN_ID).pluck(:plugin_output).each do |output|
					match = output.to_s.match(/Product Version\s*:\s*(\d+\.\d+(?:\.\d+)?)/i)
					return match[1] if match
				end

				nil
			end
		end
	end
end
