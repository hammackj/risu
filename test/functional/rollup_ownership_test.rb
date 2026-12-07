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

# Each scanner plugin may belong to at most one rollup, otherwise running the
# full post processing pipeline creates two active rollups for one finding.
class RollupOwnershipTest < ActiveSupport::TestCase
	include Risu::Models

	TEAMS = -99912

	def setup
		setup_test_database(false)
		@manager = Risu::Base::PostProcessManager.new("risu/parsers/nessus/postprocess")
		@host = Host.create!(:name => "192.0.2.30", :ip => "192.0.2.30")
	end

	def run_pipeline
		@manager.registered_postprocesses.each(&:run)
	end

	def active_rollup_plugin_ids
		Item.where(:host_id => @host.id, :rollup_finding => true).where("severity >= 0").pluck(:plugin_id).sort
	end

	test "no scanner plugin is listed in more than one rollup" do
		owners = Hash.new { |h, k| h[k] = [] }

		@manager.registered_postprocesses.each do |processor|
			Array(processor.info[:plugin_ids]).uniq.each do |plugin_id|
				owners[plugin_id] << processor.info[:description]
			end
		end

		shared = owners.select { |_, descriptions| descriptions.size > 1 }
		assert_empty shared, "plugin IDs owned by several rollups: #{shared.inspect}"
	end

	[144813, 175408, 179635].each do |plugin_id|
		test "a Teams finding #{plugin_id} produces exactly one active Teams rollup" do
			Plugin.create!(:id => plugin_id, :plugin_name => "Microsoft Teams synthetic #{plugin_id}", :risk_factor => "High")
			Item.create!(:host_id => @host.id, :plugin_id => plugin_id, :port => 0, :severity => 3, :rollup_finding => false)

			2.times do
				run_pipeline
				assert_equal [TEAMS], active_rollup_plugin_ids
				assert_equal 1, Item.where(:rollup_finding => true).where("severity >= 0").count
			end
		end
	end
end
