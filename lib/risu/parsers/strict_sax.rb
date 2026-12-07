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

		# Well-formedness checks shared by the SAX listeners.
		#
		# libxml2 reports both fatal well-formedness errors (truncation,
		# mismatched tags, trailing content) and recoverable namespace errors
		# through the SAX #error callback, without saying which is which. Real
		# scan files use undeclared prefixes such as cm:, so the recoverable
		# ones must not abort an import. Fatal errors stop the parser, so a
		# document is rejected when its root element is never closed or an
		# error arrives after the root was closed.
		#
		# Include it in a Nokogiri::XML::SAX::Document, call #strict_sax_setup
		# from initialize, #strict_sax_start / #strict_sax_end from
		# start_element / end_element, and #verify_complete! once the parser
		# returns.
		module StrictSax

			# @param root_element [String] the required root element name
			def strict_sax_setup root_element
				@strict_root_element = root_element
				@strict_root_seen = false
				@strict_root_closed = false
				@strict_errors = []
				@strict_errors_after_root = []
			end

			# Called by the parser for XML errors, see the module docs.
			def error(message)
				message = message.to_s.strip
				@strict_errors << message
				@strict_errors_after_root << message if @strict_root_closed
			end

			# @raise [Risu::Exceptions::InvalidDocument] if the first element
			#   is not the required root element
			def strict_sax_start element
				return if @strict_root_seen

				if element != @strict_root_element
					raise Risu::Exceptions::InvalidDocument, "[!] Invalid root element #{element}, expected #{@strict_root_element}"
				end

				@strict_root_seen = true
			end

			def strict_sax_end element
				@strict_root_closed = true if element == @strict_root_element
			end

			# Raises unless a complete, well formed document was parsed.
			#
			# @raise [Risu::Exceptions::InvalidDocument]
			def verify_complete!
				if !@strict_root_seen
					raise Risu::Exceptions::InvalidDocument, "[!] Malformed XML: no #{@strict_root_element} element found#{strict_error_detail}"
				elsif !@strict_root_closed
					raise Risu::Exceptions::InvalidDocument, "[!] Malformed XML: document ended before </#{@strict_root_element}>#{strict_error_detail}"
				elsif @strict_errors_after_root.any?
					raise Risu::Exceptions::InvalidDocument, "[!] Malformed XML: #{@strict_errors_after_root.first}"
				end
			end

			# Parses +document+ (a file path or an XML string) with +listener+
			# inside a database transaction, so a malformed document or a
			# database error leaves the database unchanged.
			#
			# @param listener [Nokogiri::XML::SAX::Document, StrictSax]
			# @param document [String] file path or XML
			# @raise [Risu::Exceptions::InvalidDocument]
			def self.parse listener, document
				parser = Nokogiri::XML::SAX::Parser.new(listener)

				if File.file?(document)
					parser.parse_file(document)
				else
					parser.parse(document)
				end

				listener.verify_complete!
				parser
			end

			# Name of the root element of +document+ (a file path or an XML
			# string), read by streaming up to the first element rather than
			# loading the whole document.
			#
			# @return [String, nil] the root element name, nil if there is none
			#   or the document cannot be read as XML
			def self.root_element_name document
				if File.file?(document)
					File.open(document, 'rb') { |io| first_element_name(Nokogiri::XML::Reader(io)) }
				elsif document.is_a?(String)
					first_element_name(Nokogiri::XML::Reader(document))
				end
			rescue Nokogiri::XML::SyntaxError
				nil
			end

			def self.first_element_name reader
				reader.each do |node|
					return node.name if node.node_type == Nokogiri::XML::Reader::TYPE_ELEMENT
				end

				nil
			end
			private_class_method :first_element_name

			private

			def strict_error_detail
				@strict_errors.empty? ? "" : " (#{@strict_errors.last})"
			end
		end
	end
end
