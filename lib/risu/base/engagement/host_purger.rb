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
	module Base
		module Engagement

			# Deletes hosts that match purge criteria, with everything that belongs
			# to them: their items and the items' attachments, their host
			# properties and their patches.
			class HostPurger
				# Host fields a criterion can match on
				FIELDS = ["mac", "fqdn", "ip"].freeze

				# @param criteria [Array<Hash>] each with any of "mac", "fqdn" and
				#   "ip"; a host matching any field of any criterion is purged
				def initialize(criteria:)
					@criteria = criteria || []
				end

				# Deletes the matching hosts in one transaction, so a failure part
				# way leaves the database unchanged.
				#
				# @return [Hash] :hosts_deleted and :items_deleted counts
				def call
					ids = host_ids
					return { hosts_deleted: 0, items_deleted: 0 } if ids.empty?

					ActiveRecord::Base.transaction do
						items = Item.where(:host_id => ids)

						Attachment.where(:item_id => items.select(:id)).delete_all
						items_deleted = items.delete_all
						HostProperty.where(:host_id => ids).delete_all
						Patch.where(:host_id => ids).delete_all
						hosts_deleted = Host.where(:id => ids).delete_all

						{ hosts_deleted: hosts_deleted, items_deleted: items_deleted }
					end
				end

				# @return [Array<Integer>] IDs of the matching hosts, each once
				def host_ids
					@criteria.flat_map do |criterion|
						FIELDS.filter_map do |field|
							Host.where(field => criterion[field]).pluck(:id) if criterion[field]
						end
					end.flatten.uniq
				end
			end
		end
	end
end
