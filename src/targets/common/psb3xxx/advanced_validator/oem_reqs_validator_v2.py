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
from .oem_reqs_validator_v1 import OemReqsValidatorPSB3xxxV1


class OemReqsValidatorPSB3xxxV2(OemReqsValidatorPSB3xxxV1):
    """Validator for the required policy fields when the
    IFX OEM certificate is specified"""

    def validate(self, **kwargs):
        """Run debug section validator."""

        # Skip validation if IFX OEM certificate is not specified.
        if kwargs.get("ifx_oem_cert") is None:
            return

        super().validate(**kwargs)

        mandatory_dfu = (
            self.parser.dfu,
            self.parser.reprovisioning_dfu,
        )
        self._validate_mandatory_fields(mandatory_dfu)
