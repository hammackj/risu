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

		# Base class for all post-process plugins. Subclasses are automatically registered
		# via the inherited hook and can roll up multiple Nessus plugin findings into a
		# single consolidated plugin entry.
		class PostProcessBase
			@possible_postprocesses = Array.new

			class << self
				attr_reader :possible_postprocesses
			end

			# @return [Hash] metadata hash containing :plugin_id, :plugin_name, :plugin_ids,
			#   :description, :version, :item_name, and other post-processor configuration
			attr_accessor :info

			# Callback invoked when a class inherits from PostProcessBase. Registers the
			# subclass so it can be discovered and executed by the PostProcessManager.
			#
			# @param child [Class] the subclass being registered
			#
			# @return [void]
			def self.inherited child
				possible_postprocesses << child
			end

			# Compares two post-processors for equality based on their plugin ID.
			#
			# @param other [PostProcessBase, nil] the other post-processor to compare
			#
			# @return [Boolean] true if both have the same plugin_id
			def == other

				if self.info.nil? || self.info[:plugin_id].nil?
					false
				elsif other.nil? || other.info.nil? || other.info[:plugin_id].nil?
					false
				else
					self.info[:plugin_id] == other.info[:plugin_id]
				end
			end

			# Compares two post-processors by plugin ID for sorting purposes.
			#
			# @param other [PostProcessBase] the other post-processor to compare
			#
			# @return [Integer] -1, 0, or 1
			def <=> other
				if self.info[:plugin_id] < other.info[:plugin_id]
					-1
				elsif self.info[:plugin_id] > other.info[:plugin_id]
					1
				else
					0
				end
			end

			# Creates or updates a rollup Plugin record by aggregating metadata from all
			# constituent plugin IDs (CVSS scores, exploit availability, risk factor, etc.).
			#
			# @return [Boolean] result of the Plugin#save call
			def create_plugin

				plugin = Plugin.find_by(:id => @info[:plugin_id])

				if plugin.nil?
					plugin = Plugin.new
				end

				# Populate items from post process module
				plugin.id = @info[:plugin_id]
				plugin.plugin_name = @info[:plugin_name]
				plugin.description = @info[:description]
				plugin.plugin_version = @info[:version]
				plugin.plugin_publication_date = @info[:publication_date]
				plugin.plugin_modification_date = @info[:modification_date]

				# Boiler plate for all roll up plugins
				plugin.family_name = "Risu Rollup Plugins"
				plugin.synopsis = "Software often has vulnerabilities that are corrected in newer versions. It was determined that an older version of the software is installed on this system."
				plugin.solution = "If possible, update to the latest version of the software."
				plugin.plugin_type = "Rollup"
				plugin.rollup = true
				plugin.compliance = false

				# Find oldest vuln date.
				begin
					p = Plugin.where(:id => @info[:plugin_ids]).where.not(:vuln_publication_date => nil).order(:vuln_publication_date).first
					unless p.nil?
						plugin.vuln_publication_date = p.vuln_publication_date
					end
				end

				begin
					p = Plugin.where(:id => @info[:plugin_ids]).where.not(:cvss_base_score => nil).order(:cvss_base_score).last
					unless p.nil?
						plugin.cvss_base_score = p.cvss_base_score
						plugin.cvss_vector = p.cvss_vector
					end
				end

				begin
					p = Plugin.where(:id => @info[:plugin_ids]).where.not(:cvss_temporal_score => nil).order(:cvss_temporal_score).last
					unless p.nil?
						plugin.cvss_temporal_score = p.cvss_temporal_score
						plugin.cvss_temporal_vector = p.cvss_temporal_vector
					end
				end

				if Plugin.where(:id => @info[:plugin_ids], :exploit_available => true).count > 0
					plugin.exploit_available = true
				end

				if Plugin.where(:id => @info[:plugin_ids], :exploit_framework_core => "true").count > 0
					plugin.exploit_framework_core = true
				end

				if Plugin.where(:id => @info[:plugin_ids], :exploit_framework_metasploit => "true").count > 0
					plugin.exploit_framework_metasploit = true
				end

				if Plugin.where(:id => @info[:plugin_ids], :exploit_framework_canvas => "true").count > 0
					plugin.exploit_framework_canvas = true
				end

				if Plugin.where(:id => @info[:plugin_ids], :exploit_framework_exploithub => "true").count > 0
					plugin.exploit_framework_exploithub = true
				end

				if Plugin.where(:id => @info[:plugin_ids], :exploit_framework_d2_elliot => "true").count > 0
					plugin.exploit_framework_d2_elliot = true
				end

				if Plugin.where(:id => @info[:plugin_ids], :in_the_news => true).count > 0
					plugin.in_the_news = true
				end

				if Plugin.where(:id => @info[:plugin_ids], :exploited_by_malware => "true").count > 0
					plugin.exploited_by_malware = true
				end

				["Critical", "High", "Medium", "Low", "Info"].each do |risk|
					if Plugin.where(:id => @info[:plugin_ids], :risk_factor => risk).size > 0
						plugin.risk_factor = risk
						break
					end
				end

				begin
					p = Plugin.where(:id => @info[:plugin_ids]).where.not(:stig_severity => nil).order(:stig_severity).first
					unless p.nil?
						plugin.stig_severity = p.stig_severity
					end
				end

				# Broken
				#plugin.references << References.where(:plugin_id => @info[:plugin_ids], :reference_name => "cve")

				plugin.save
			end

			# Creates or updates the rollup Item for a host.
			#
			# There is exactly one rollup item per host and rollup plugin, so
			# running post processing again updates it rather than adding another.
			# Duplicate rollup items left behind by earlier versions are removed.
			#
			# @param host_id [Integer] the database ID of the host
			# @param severity [Integer] the severity level for the rollup finding
			#
			# @return [Item] the rollup item
			def create_item host_id, severity
				existing = Item.where(:host_id => host_id, :plugin_id => @info[:plugin_id], :rollup_finding => true).order(:id).to_a
				item = existing.shift || Item.new(:host_id => host_id, :plugin_id => @info[:plugin_id], :rollup_finding => true)

				Item.where(:id => existing.map(&:id)).delete_all unless existing.empty?

				item.plugin_output = nil
				item.port = 0
				item.severity = severity
				item.plugin_name = @info[:item_name]
				item.save!

				item
			end

			# The original (pre-rollup) severity of a finding.
			#
			# A finding that was already rolled up has severity -1 and keeps its
			# original severity in real_severity.
			#
			# @param item [Item]
			#
			# @return [Integer, nil] the original severity
			def self.original_severity item
				item.severity == -1 ? item.real_severity : item.severity
			end

			# Checks whether any findings exist for this post-processor's constituent plugin IDs.
			#
			# @return [Boolean] true if at least one Item exists for the tracked plugin IDs
			def has_findings
				Item.where(:plugin_id => @info[:plugin_ids]).count > 0
			end

			# Checks whether a specific host has findings for this post-processor's constituent plugin IDs.
			#
			# @param host_id [Integer] the database ID of the host to check
			#
			# @return [Boolean] true if at least one Item exists for the host and tracked plugin IDs
			def has_host_findings(host_id)
				Item.where(:plugin_id => @info[:plugin_ids]).where(:host_id => host_id).count > 0
			end

			# Returns the higher of two severity values, used to track the maximum severity
			# across multiple findings during rollup processing.
			#
			# @param current_severity [Integer] the running maximum severity
			# @param severity [Integer] the severity of the current finding
			#
			# @return [Integer] the greater of the two severity values
			def calculate_severity current_severity, severity
				if severity > current_severity
					return severity
				else
					return current_severity
				end
			end

			# Executes the post-processor: creates the rollup plugin, downgrades original
			# findings to severity -1, and creates consolidated rollup items per host.
			#
			# Safe to run repeatedly: findings that were already rolled up keep
			# their original severity in real_severity, and each host keeps a
			# single rollup item that is updated in place. Runs in a transaction so
			# a failure part way through leaves the data unchanged. Findings are
			# updated in SQL and never loaded, so memory use does not grow with
			# the size of their plugin output.
			#
			# @return [void]
			def run
				if !has_findings()
					return
				end

				ActiveRecord::Base.transaction do
					# If this is a "roll up" post-process, create a plugin
					if Plugin.where(:id => @info[:plugin_ids]).count > 0
						create_plugin()
					end

					findings = Item.where(:plugin_id => @info[:plugin_ids], :rollup_finding => [false, nil])

					# Work in SQL on the severity columns only: findings can carry
					# large plugin output and compliance text that a rollup never
					# needs, so no finding is loaded into memory.
					#
					# Each host's rollup gets the highest original severity of its
					# findings. A finding that was already rolled up keeps its
					# original severity in real_severity.
					original = Arel.sql("CASE WHEN items.severity = -1 THEN items.real_severity ELSE items.severity END")
					host_severities = findings.group(:host_id).maximum(original)

					# Hide the findings behind the rollup, keeping their original
					# severity. The assignments are listed so that both SQLite (which
					# reads the old row) and MySQL (which applies them left to right)
					# copy the severity before replacing it.
					findings.where.not(:severity => -1).update_all("real_severity = severity, severity = -1")

					host_severities.each do |host_id, severity|
						create_item(host_id, severity || 0)
					end
				end
			end
		end
	end
end
