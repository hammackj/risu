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
			# Hosts in numeric IP address order.
			module Ordering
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
			end

			extend Ordering
		end
	end
end
