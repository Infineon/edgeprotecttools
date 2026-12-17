# (c) 2026, Infineon Technologies AG, or an affiliate of Infineon
# Technologies AG.  SPDX-License-Identifier: Apache-2.0
# 
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
# 
#     http://www.apache.org/licenses/LICENSE-2.0
# 
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from ...dependencies_validation import DependenciesValidatorRunner
from ...mxs22.dependencies_validator import SysapValidator
from .oem_debug_validator import OemDebugValidatorPSB3xxx
from .oem_reqs_validator_v1 import OemReqsValidatorPSB3xxxV1


class DependencyValidatorPSB3xxx(DependenciesValidatorRunner):
    """Validates policy dependencies for psb3xxx family"""

    def __init__(self, parser):
        self.validators = {
            'pre_build': [
                OemDebugValidatorPSB3xxx,
                SysapValidator
            ]
        }
        super().__init__(parser, self.validators)
