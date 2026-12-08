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


require 'yaml'
require 'date'
require 'active_support/core_ext/object/deep_dup'
require 'active_support/core_ext/hash/deep_merge'

module Risu
	module Base

		# EngagementConfig loads per-engagement configuration from a YAML file.
		#
		# This provides all non-scan data needed by report templates: phishing
		# campaign results, pen test findings, recommendations, unmitigated
		# findings from risu_db_diff, and engagement metadata.
		#
		# == Config File Resolution
		#
		# The config file is resolved in this order:
		#   1. Explicit file path passed to initialize
		#   2. RISU_ENGAGEMENT_CONFIG environment variable
		#   3. First match from SEARCH_FILES in the current working directory
		#   4. Falls back to DEFAULTS if no file is found
		#
		# == Usage
		#
		#   config = Risu::Base::EngagementConfig.new
		#   config = Risu::Base::EngagementConfig.new("/path/to/risu_engagement.yml")
		#
		# == YAML Structure
		#
		# The config file has four top-level sections:
		#
		#   engagement:     Vulnerability assessment settings (external assessment,
		#                   unmitigated findings, previous scan date)
		#   phishing:       Phishing campaign data (campaigns, results files)
		#   recommendations: Prioritized remediation list (plain strings or
		#                   title/detail objects)
		#   pen_test:       Penetration test data (targets, findings, risk matrix,
		#                   tools, glossary, references, conclusion)
		#
		# See docs/risu_engagement.yml.example for the full schema.
		#
		class EngagementConfig
			# @return [Hash] The merged configuration data
			attr_reader :data

			# Default config filename
			DEFAULT_FILE = "risu_engagement.yml"

			# Recursively freezes a structure of hashes, arrays and strings.
			#
			# @param value [Object]
			# @return [Object] the frozen value
			def self.deep_freeze(value)
				case value
				when Hash
					value.each_value { |v| deep_freeze(v) }
				when Array
					value.each { |v| deep_freeze(v) }
				end

				value.freeze
			end

			# Default values for all config sections. Deep merged with the loaded
			# YAML so that missing keys don't cause nil errors. Frozen throughout
			# so it cannot be modified by accident; every instance works on its
			# own deep copy.
			DEFAULTS = deep_freeze({
				"engagement" => {
					"external_assessment" => false,
					"external_date" => nil,
					"has_unmitigated_findings" => false,
					"unmitigated_file" => nil,
					"unmitigated_min_severity" => 3,
					"previous_scan_date" => nil,
					"confidentiality_level" => "Confidential"
				},
				"phishing" => {
					"enabled" => false,
					"has_results" => false,
					"campaigns" => []
				},
				"recommendations" => [],
				"pen_test" => {
					"enabled" => false,
					"overall_risk" => "Low",
					"start_date" => nil,
					"end_date" => nil,
					"summary" => "",
					"targets" => {},
					"open_ports" => [],
					"findings" => [],
					"risk_matrix" => [],
					"recommendations" => [],
					"tools" => [],
					"glossary" => {},
					"references" => {}
				},
				"purge_hosts" => [],
				"reports" => {
					"prefix" => "",
					"filtered" => [],
					"unfiltered" => []
					# csv_filtered / csv_unfiltered have no defaults on purpose: when
					# absent their accessors fall back to the legacy "csv" key.
				}
			})

			# Classes allowed in an engagement config besides the basic YAML types:
			# unquoted dates (2026-01-01) and timestamps (2026-01-01 09:00:00).
			PERMITTED_CLASSES = [Date, Time].freeze

			# Files to search for in the current working directory
			SEARCH_FILES = [
				"risu_engagement.yml",
				"risu_pen_test.yml"
			].freeze

			# Loads engagement configuration from a YAML file.
			#
			# @param file [String, nil] Path to config file. If nil, searches
			#   ENV["RISU_ENGAGEMENT_CONFIG"] then SEARCH_FILES in the CWD.
			def initialize(file = nil)
				file ||= ENV["RISU_ENGAGEMENT_CONFIG"]
				file ||= find_config_file

				@data = DEFAULTS.deep_dup
				@data.deep_merge!(load_file(file)) if file && File.exist?(file)
			end

			private

			# Searches SEARCH_FILES for the first existing config file
			#
			# @return [String, nil] Path to found file or nil
			def find_config_file
				SEARCH_FILES.each do |f|
					return f if File.exist?(f)
				end
				nil
			end

			public

			# --- Engagement Section ---

			# @return [Hash] Raw engagement configuration
			def engagement
				@data["engagement"] || {}
			end

			# @return [Boolean] Whether an external assessment was performed
			def external_assessment?
				engagement["external_assessment"] == true
			end

			# @return [String, Date, nil] Date of the external assessment, a Date
			#   when it is written unquoted in the YAML
			def external_date
				engagement["external_date"]
			end

			# @return [Boolean] Whether unmitigated findings data is available
			def has_unmitigated_findings?
				engagement["has_unmitigated_findings"] == true
			end

			# @return [String, Date, nil] Date label for the previous scan, a Date
			#   when it is written unquoted in the YAML
			def previous_scan_date
				engagement["previous_scan_date"]
			end

			# @return [String] Confidentiality level for the report (e.g. "Confidential", "Internal Use Only")
			def confidentiality_level
				engagement["confidentiality_level"] || "Confidential"
			end

			# --- Phishing Section ---

			# @return [Hash] Raw phishing configuration
			def phishing
				@data["phishing"] || {}
			end

			# @return [Boolean] Whether phishing assessment is enabled
			def phishing_enabled?
				phishing["enabled"] == true
			end

			# @return [Boolean] Whether phishing has per-user result CSVs
			def phishing_has_results?
				phishing["has_results"] == true
			end

			# @return [Array<Hash>] List of phishing campaign configs. Each
			#   campaign has keys: name, description, date_range, timespan_hours,
			#   sent, delivered, opened, clicked, submitted, reported, results_file
			def campaigns
				phishing["campaigns"] || []
			end

			# --- Recommendations Section ---

			# @return [Array] List of recommendations. Each element is either a
			#   plain String or a Hash with "title" and "detail" keys.
			def recommendations
				@data["recommendations"] || []
			end

			# --- Pen Test Section ---

			# @return [Hash] Raw pen test configuration
			def pen_test
				@data["pen_test"] || {}
			end

			# @return [Boolean] Whether the pen test section is enabled
			def pen_test_enabled?
				pen_test["enabled"] == true
			end

			# @return [Hash] Targets keyed by asset ID (e.g. "H-001").
			#   Each value has "ip" and "description" keys.
			def pen_test_targets
				pen_test["targets"] || {}
			end

			# @return [Array<Hash>] List of pen test findings. Each finding has
			#   keys: id, title, severity, likelihood, impact, status,
			#   affected_assets, description, evidence_description, impact_detail,
			#   likelihood_detail, recommendation, evidence_files
			def pen_test_findings
				pen_test["findings"] || []
			end

			# Looks up a single finding by its ID (e.g. "F-001")
			#
			# @param finding_id [String] The finding ID to look up
			# @return [Hash] The finding hash, or empty hash if not found
			def pen_test_finding_details(finding_id)
				finding = pen_test_findings.find { |f| f["id"] == finding_id }
				finding || {}
			end

			# @return [Array<Hash>] Open ports discovered during the pen test.
			#   Each entry has: host, port, protocol, service, version, notes
			def pen_test_open_ports
				pen_test["open_ports"] || []
			end

			# @return [Array<Hash>] Risk matrix rows. Each row has: impact,
			#   low, medium, high (cell contents for each likelihood column)
			def pen_test_risk_matrix
				pen_test["risk_matrix"] || []
			end

			# @return [Array<String>] Pen test specific recommendations
			def pen_test_recommendations
				pen_test["recommendations"] || []
			end

			# @return [Array<Hash>] Tools used during the pen test.
			#   Each entry has: name, version, description
			def pen_test_tools
				pen_test["tools"] || []
			end

			# @return [Hash] Glossary of terms (term => definition)
			def pen_test_glossary
				pen_test["glossary"] || {}
			end

			# @return [Hash] References (name => URL)
			def pen_test_references
				pen_test["references"] || {}
			end

			# @return [String] Overall risk rating (e.g. "Critical", "High", "Medium", "Low")
			def pen_test_overall_risk
				pen_test["overall_risk"] || "Low"
			end

			# @return [Date] Pen test start date
			def pen_test_start_date
				parse_config_date(pen_test["start_date"])
			end

			# @return [Date] Pen test end date
			def pen_test_end_date
				parse_config_date(pen_test["end_date"])
			end

			# @return [String] Executive summary narrative for the pen test
			def pen_test_summary
				pen_test["summary"] || ""
			end

			# Builds a severity count hash from pen test findings for graphing.
			#
			# @return [Hash] e.g. {"Critical"=>1, "High"=>2, "Medium"=>1, "Low"=>0}
			def pen_test_severity_counts
				counts = { "Critical" => 0, "High" => 0, "Medium" => 0, "Low" => 0 }
				pen_test_findings.each do |f|
					sev = f["severity"]
					counts[sev] = (counts[sev] || 0) + 1 if counts.key?(sev)
				end
				counts
			end

			# --- Unmitigated Findings ---

			# Loads unmitigated findings from the risu_db_diff shared_items_global.csv.
			# Findings are grouped by plugin name, ranked by severity then affected
			# host count, and limited to the top N results. See
			# Engagement::UnmitigatedFindingsReader.
			#
			# @param limit [Integer] Maximum number of findings to return (default 10)
			# @return [Array<Hash>] Each hash has keys: :finding, :severity,
			#   :host_count, :hosts, :since, :sort_sev
			def unmitigated_findings(limit = 10)
				Engagement::UnmitigatedFindingsReader.new(
					path: engagement["unmitigated_file"],
					min_severity: engagement["unmitigated_min_severity"]
				).call(limit: limit)
			end

			# --- Findings Trend Graph ---

			# Persistent and new finding counts against the previous scan. See
			# Engagement::FindingsTrend.
			#
			# @return [Hash, nil] :persistent, :new_findings and :current_total, or
			#   nil when no unmitigated_file is configured or it does not exist
			def findings_trend
				Engagement::FindingsTrend.new(path: engagement["unmitigated_file"]).call
			end

			# Bar chart comparing persistent and new findings between the previous
			# scan and this one (Graphs::FindingsTrendGraph).
			#
			# @return [StringIO, nil] PNG image data, or nil if no diff file
			def findings_trend_graph
				counts = findings_trend
				counts && Risu::Graphs::FindingsTrendGraph.from_counts(counts).to_png
			end

			# --- Phishing Results ---

			# Loads phishing campaign results from a CSV file.
			# Returns an array of arrays suitable for passing to a Prawn table.
			#
			# Expected CSV format: name,ip,email,status
			#
			# @param file [String, nil] Path to the phishing results CSV
			# @return [Array<Array<String>>] Each inner array is [name, ip, email, status]
			def load_phishing_results(file)
				Engagement::PhishingResultsReader.new(path: file).call
			end

			# --- Purge Hosts Section ---

			# @return [Array<Hash>] List of host match criteria for purging.
			#   Each entry can have keys: "mac", "fqdn", "ip"
			def purge_hosts_list
				@data["purge_hosts"] || []
			end

			# Removes hosts matching the purge_hosts criteria from the database,
			# with everything that belongs to them, in one transaction. See
			# Engagement::HostPurger.
			#
			# @return [Hash] summary with :hosts_deleted and :items_deleted counts
			def purge_hosts!
				Engagement::HostPurger.new(criteria: purge_hosts_list).call
			end

			# IDs of the hosts matching any purge_hosts criterion ("mac", "fqdn" or
			# "ip"), each listed once.
			#
			# @return [Array<Integer>]
			def purge_host_ids
				Engagement::HostPurger.new(criteria: purge_hosts_list).host_ids
			end

			# --- Reports Section ---

			# @return [Hash] Raw reports configuration
			def reports
				@data["reports"] || {}
			end

			# @return [String] Report filename prefix
			def report_prefix
				reports["prefix"] || ""
			end

			# @return [Array<Hash>] Raw filtered report entries.
			#   Each entry is a Hash with "template" and optional "package" keys,
			#   or a plain String for backwards compatibility.
			def filtered_entries
				reports["filtered"] || []
			end

			# @return [Array<String>] Template names for filtered report builds
			def filtered_templates
				filtered_entries.map { |e| e.is_a?(Hash) ? e["template"] : e }
			end

			# @return [Array<Hash>] Raw unfiltered report entries.
			def unfiltered_entries
				reports["unfiltered"] || []
			end

			# @return [Array<String>] Template names for unfiltered report builds
			def unfiltered_templates
				unfiltered_entries.map { |e| e.is_a?(Hash) ? e["template"] : e }
			end

			# @return [Array<Hash>] Filtered CSV report definitions.
			#   Each entry has "template", "suffix", and optional "package" keys.
			def csv_filtered_reports
				reports["csv_filtered"] || reports["csv"] || []
			end

			# @return [Array<Hash>] Unfiltered CSV report definitions.
			#   Each entry has "template", "suffix", and optional "package" keys.
			def csv_unfiltered_reports
				reports["csv_unfiltered"] || reports["csv"] || []
			end

			# Returns template names from filtered entries marked for packaging
			#
			# @return [Array<String>] Template names where package is true
			def package_filtered_templates
				filtered_entries.select { |e| e.is_a?(Hash) && e["package"] == true }
					.map { |e| e["template"] }
			end

			# Returns template names from unfiltered entries marked for packaging
			#
			# @return [Array<String>] Template names where package is true
			def package_unfiltered_templates
				unfiltered_entries.select { |e| e.is_a?(Hash) && e["package"] == true }
					.map { |e| e["template"] }
			end

			# Returns filtered CSV report entries marked for packaging
			#
			# @return [Array<Hash>] CSV entries where package is true
			def package_csv_filtered_reports
				csv_filtered_reports.select { |e| e["package"] == true }
			end

			# Returns unfiltered CSV report entries marked for packaging
			#
			# @return [Array<Hash>] CSV entries where package is true
			def package_csv_unfiltered_reports
				csv_unfiltered_reports.select { |e| e["package"] == true }
			end

			private

			# Safely loads an engagement config file. Only basic YAML types plus
			# PERMITTED_CLASSES are accepted; aliases and arbitrary object tags
			# are rejected.
			#
			# @param file [String] Path to the config file
			# @return [Hash] The loaded configuration, empty for an empty file
			# @raise [ArgumentError] if the top level is not a mapping
			# @raise [Psych::Exception] for invalid YAML or disallowed classes
			def load_file(file)
				loaded = YAML.safe_load(File.read(file), permitted_classes: PERMITTED_CLASSES, aliases: false)
				return {} if loaded.nil?

				unless loaded.is_a?(Hash)
					raise ArgumentError, "Engagement config #{file} must be a YAML mapping, got #{loaded.class}"
				end

				loaded
			end

			# Coerces a config value into a Date, tolerating nil, blank, and
			# unparseable strings by falling back to today's date.
			#
			# @param value [Date, Time, String, nil] Raw value from the engagement config
			# @return [Date] Parsed date, or Date.today when absent/blank/invalid
			def parse_config_date(value)
				return value.to_date if value.is_a?(Time)
				return value if value.is_a?(Date)
				str = value.to_s.strip
				return Date.today if str.empty?

				begin
					Date.parse(str)
				rescue ArgumentError
					Date.today
				end
			end
		end
	end
end
