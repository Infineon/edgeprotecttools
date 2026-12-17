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
import os

from ..mxs22 import PolicyValidatorMXS22


class PolicyValidatorPSB3xxx(PolicyValidatorMXS22):
    """Policy validator for PSB3xxx platform"""

    _schemas = {
        'prov_icv_sort': None,
        'device_identity_item': None,
        'device_identity_images': None,
        'prov_icv_provisioned': None,
        'prov_icv_normal_provisioned': None,
        'prov_oem': None
    }

    def __init__(self, policy_parser, version_validator, schemas,
                 dependency_validator):
        super().__init__(policy_parser, version_validator,
                         schemas if schemas else self._schemas,
                         dependency_validator)
