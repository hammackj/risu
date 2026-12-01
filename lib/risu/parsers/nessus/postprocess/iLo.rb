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
			module PostProcess
				class ILoRollup < Risu::Base::PostProcessBase

					#
					def initialize
						@info =
						{
							:description => "iLO Patch Rollup",
							:plugin_id => -99942,
							:plugin_name => "Missing the latest iLO Patches",
							:item_name => "Update to the latest iLO Patches",
							:plugin_ids => [
122032, #HIGH, iLO 4 < 2.60 / iLO 5 < 1.30 Multiple Vulnerabilities
125342, #HIGH, iLO 4 < 2.70 / iLO 5 < 1.40a Multiple Vulnerabilities
122095, #CRITICAL, iLO 4 < 2.53 Remote Code Execution Vulnerability
122187, #MEDIUM, iLO 3 < 1.88 / iLO 4 < 2.44 XSS Vulnerability
122191, #MEDIUM, iLO 3 < 1.85 / iLO 4 < 2.22 Denial of Service Vulnerability
102803, #CRITICAL, HP iLO 4 <= 2.52 RCE
134976, #HIGH, iLO 3 < 1.90 / iLO 4 < 2.61 / iLO 5 < 1.35 Remote Code Execution Vulnerability (HPESBHF03866)
140770, #HIGH, HP iLO 3 < 1.93 / HP iLO 4 < 2.75 / HP iLO Superdome 4 < 1.64 / HP iLO 5 < 2.18 / HP Moonshot/Edgeline iLO 5 < 2.30 Ripple20 Multiple vulnerabilities
162139, #HIGH, iLO 4 < 2.80 DoS
366538, #CRITICAL, HPE iLO 5 < 3.22 / iLO 6 < 1.79 / iLO 7 < 1.25.01 Multiple Vulnerabilities (HPESBHF05170)
							]
						}
					end
				end
			end
		end
	end
end
