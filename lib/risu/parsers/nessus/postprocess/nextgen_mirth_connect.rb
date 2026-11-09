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
				class NextGENMirthConnect < Risu::Base::PostProcessBase

					#
					def initialize
						@info =
						{
							:description => "NextGen Mirth Connect Patch Rollup",
							:plugin_id => -99929,
							:plugin_name => "Missing the latest NextGen Mirth Connect",
							:item_name => "Update to the latest NextGen Mirth Connect",
							:plugin_ids => [
183968, #CRITICAL, NextGen Mirth Connect < 4.4.0 RCE (CVE-2023-37679) 
183969, #CRITICAL, NextGen Mirth Connect < 4.4.1 RCE (CVE-2023-43208)
348149, #HIGH, NextGen Mirth Connect < 4.7.2 Multiple Vulnerabilities (ICSMA-26-253-01)
							]
						}
					end
				end
			end
		end
	end
end


