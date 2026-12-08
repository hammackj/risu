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

			# How sure Nessus was of a host's operating system, and the Windows
			# version the host reported over SMB (plugin 10785): correcting OS names
			# from the SMB build and finding unsupported Windows releases by version.
			module OperatingSystemIdentification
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

				# Class methods, extended onto Host
				module ClassMethods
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
				end
			end

			include OperatingSystemIdentification
			extend OperatingSystemIdentification::ClassMethods
		end
	end
end
