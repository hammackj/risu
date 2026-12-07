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
    # Report Model
    class Report < ActiveRecord::Base
      has_many :hosts
      belongs_to :policy

      class << self
        attr_accessor :title, :author, :company, :classification, :network, :owner, :location, :stakeholders, :reviewers,
                      :extra

        # Start time of the scan: the start time of the first imported host
        # that has one.
        #
        # @return [Time, nil] nil when no host has a start time, for example
        #   an empty database or a scan without HOST_START
        def scan_date
          Host.where.not(:start => nil).order(:id).pick(:start)
        end

        # The scan date as display text.
        #
        # @param format [String, nil] strftime format; nil gives Time#to_s
        # @param unknown [String] text used when the scan date is not known
        #
        # @return [String]
        def scan_date_text(format = nil, unknown: "Unknown")
          date = scan_date
          return unknown if date.nil?

          format.nil? ? date.to_s : date.strftime(format)
        end

        #
        # @TODO comment this / rewrite this
        #
        def scanner_nessus_ratings_text_legacy
          text = "The vulnerability scanner used by #{Report.company} rates the findings as follows: Critical, High, Medium, Low and Informational. Critical findings represent a security gap and the highest risk rating. These generally represent vulnerabilities that can lead to full system compromise due to missing security patches. Critical findings should be remediated first as they generally leave the network wide open. High findings are slightly less severe than Critical findings however, the severity depends on the calculated CVSS base score. Medium findings are considered a security warning; these are not as severe as high but should be evaluated on a risk-by-risk basis. These are typically configuration errors that can lead to information disclosures such as usernames, passwords, and configuration settings. Low findings are identified as security notes; these provide information the scanner discovered during the scanning process. The information includes items such as hostname, domain name, and MAC address. Open Port findings represent the open ports on each system that the scanner found during the scan process. These should be evaluated against firewall settings to test the firewall configurations.\n\n"

          text << "After the scanner is complete, the scanner evaluates each finding and bases it on the Common Vulnerability Scoring System (CVSS) score assigned to each finding. Any findings with a CVSS base score of 10 are upgraded to a Critical finding. These represent vulnerabilities that are trivial to gain administrator access to the system, with little to no effort. For more information on the CVSS scoring system please visit: https://nvd.nist.gov/vuln-metrics/cvss.\n\n"

          text
        end

        def scanner_nessus_ratings_text
          <<~TEXT
            #{Report.company}'s vulnerability scanner rates findings as:

            - Critical: highest risk; remediate first.
            - High: severe; prioritize remediation.
            - Medium: notable; often misconfigurations.
            - Low: minor or hard to exploit.
            - Informational: environmental details.
            - Open Port: observed services; validate against firewall policy.

            Severities align to CVSS base scores; items with a CVSS score of 10 are treated as Critical. Learn more: https://nvd.nist.gov/vuln-metrics/cvss
          TEXT
        end
      end
    end
  end
end
