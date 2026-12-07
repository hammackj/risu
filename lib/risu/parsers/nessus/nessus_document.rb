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
	module Parsers
		module Nessus

			# A Object to represents the Nessus XML file in memory
			class NessusDocument
				attr_accessor :new_tags

				# Creates a instance of the NessusDocument class
				def initialize document
					@document = document
					@new_tags = Array.new
				end

				# The root element of a supported (.nessus v2) document
				ROOT_ELEMENT = "NessusClientData_v2"

				# Checks that the document looks like a .nessus v2 file by streaming
				# up to its root element. This does not load the whole file; full
				# well-formedness is enforced while parsing, see #parse.
				#
				# @return [Boolean] True if valid, False if invalid
				def valid?
					Risu::Parsers::StrictSax.root_element_name(@document) == ROOT_ELEMENT
				end

				# Invokes the SAX parser on the XML document.
				#
				# The whole import runs in a single database transaction, so a
				# malformed or truncated document, or a database error part way
				# through, leaves the database unchanged.
				#
				# @raise [Risu::Exceptions::InvalidDocument] if the XML is malformed
				#   or its root element is not NessusClientData_v2
				def parse
					ActiveRecord::Base.transaction do
						listener = NessusSaxListener.new
						@parser = Risu::Parsers::StrictSax.parse(listener, @document)
						@new_tags = listener.new_tags.map(&:strip).uniq
					end
				end

				# Fixes the ip field if nil and replaces it with the name if its an ip
				def fix_ips
					@hosts = Host.all

					@hosts.each do |host|
						if host.ip.nil?
							begin
								ip = IPAddr.new host.name
								host.ip = ip.to_string
								host.save
							rescue ArgumentError
								next
							end
						end
					end
				end
			end
		end
	end
end
