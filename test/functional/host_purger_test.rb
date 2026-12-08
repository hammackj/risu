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

require 'test_helper'
require 'tmpdir'
require 'minitest/mock'

# HostPurger must remove everything belonging to the purged hosts,
# attachments included, and nothing else; all or nothing.
class HostPurgerTest < ActiveSupport::TestCase
	include Risu::Models

	def setup
		setup_test_database(false)
		@tmpdir = Dir.mktmpdir

		@purged = seed_host("192.0.2.1", "assessor.example.com", "AA:BB:CC:DD:EE:01", items: 2)
		@kept = seed_host("192.0.2.2", "server.example.com", "AA:BB:CC:DD:EE:02", items: 1)
	end

	def teardown
		FileUtils.rm_rf(@tmpdir)
	end

	def seed_host(ip, fqdn, mac, items:)
		host = Host.create!(:name => ip, :ip => ip, :fqdn => fqdn, :mac => mac)
		HostProperty.create!(:host_id => host.id, :name => "host-ip", :value => ip)
		Patch.create!(:host_id => host.id, :name => "MS-XX", :value => "1")
		items.times do |i|
			item = Item.create!(:host_id => host.id, :plugin_id => 990900 + i, :severity => 2, :port => 0)
			2.times { |n| Attachment.create!(:item_id => item.id, :name => "evidence-#{n}.txt", :value => "synthetic") }
		end
		host
	end

	def purger(*criteria)
		Risu::Base::Engagement::HostPurger.new(criteria: criteria)
	end

	def records_of(host)
		item_ids = Item.where(:host_id => host.id).pluck(:id)
		{
			host: Host.where(:id => host.id).count,
			items: item_ids.size,
			attachments: Attachment.where(:item_id => item_ids).count,
			properties: HostProperty.where(:host_id => host.id).count,
			patches: Patch.where(:host_id => host.id).count
		}
	end

	test "purging a host removes its items, their attachments, properties and patches" do
		kept_before = records_of(@kept)

		result = purger({ "ip" => "192.0.2.1" }).call

		assert_equal({ hosts_deleted: 1, items_deleted: 2 }, result)
		assert_equal({ host: 0, items: 0, attachments: 0, properties: 0, patches: 0 }, records_of(@purged))
		assert_equal 0, Attachment.where.not(:item_id => Item.select(:id)).count, "no attachment is left without its item"
		assert_equal kept_before, records_of(@kept)
	end

	test "several criteria matching the same host purge it once" do
		result = purger({ "ip" => "192.0.2.1" }, { "fqdn" => "assessor.example.com" }, { "mac" => "AA:BB:CC:DD:EE:01" }).call

		assert_equal({ hosts_deleted: 1, items_deleted: 2 }, result)
		assert_equal 1, Host.count
	end

	test "no matching host changes nothing" do
		before = [Host.count, Item.count, Attachment.count, HostProperty.count, Patch.count]

		assert_equal({ hosts_deleted: 0, items_deleted: 0 }, purger({ "ip" => "198.51.100.1" }).call)
		assert_equal({ hosts_deleted: 0, items_deleted: 0 }, purger.call)
		assert_equal({ hosts_deleted: 0, items_deleted: 0 }, Risu::Base::Engagement::HostPurger.new(criteria: nil).call)
		assert_equal before, [Host.count, Item.count, Attachment.count, HostProperty.count, Patch.count]
	end

	test "each field matches on its own" do
		assert_equal [@purged.id], purger({ "mac" => "AA:BB:CC:DD:EE:01" }).host_ids
		assert_equal [@purged.id], purger({ "fqdn" => "assessor.example.com" }).host_ids
		assert_equal [@purged.id, @kept.id], purger({ "ip" => "192.0.2.1" }, { "ip" => "192.0.2.2" }).host_ids
		assert_equal [], purger({ "name" => "192.0.2.1" }).host_ids, "only mac, fqdn and ip are matched"
	end

	test "EngagementConfig#purge_hosts! purges the purge_hosts list" do
		file = File.join(@tmpdir, "risu_engagement.yml")
		File.write(file, "purge_hosts:\n  - ip: \"192.0.2.1\"\n")
		config = Risu::Base::EngagementConfig.new(file)

		assert_equal [@purged.id], config.purge_host_ids
		assert_equal({ hosts_deleted: 1, items_deleted: 2 }, config.purge_hosts!)
		assert_equal [@kept.id], Host.pluck(:id)
	end

	test "a failure part way rolls the whole purge back" do
		before = records_of(@purged)
		purge = purger({ "ip" => "192.0.2.1" })

		# Attachments and items are deleted before patches, so this fails part way.
		Patch.stub(:where, ->(*) { raise ActiveRecord::StatementInvalid, "synthetic failure" }) do
			assert_raises(ActiveRecord::StatementInvalid) { purge.call }
		end

		assert_equal before, records_of(@purged)
	end
end
