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
from .....core.dependecy_validator import DependencyValidator
from ....common.mxs22.asset_enums import ApPermission, CpuControlType


class OemDebugValidatorPSB3xxx(DependencyValidator):
    """Validator for the PSB3xxx OEM debug section"""

    def validate(self, **kwargs) -> None:
        """Runs PSB3xxx debug section validator"""
        self.validate_ap_restrictions()
        self.validate_debug_key()

    def validate_debug_key(self) -> None:
        """Checks if a PSB3xxx debug key is required"""
        if (self._is_debug_certificate_allowed()
                and self._is_debug_key_missing()):
            self.add_msg('Incomplete policy. The debug key is required when '
                            'the debug certificate is allowed')

    def validate_ap_restrictions(self) -> None:
        """Checks system and CM33 access port restrictions"""
        cm33_ap = self.parser.debug_smart_ap('debug', 'oem_subsystem', 'cm33_0', ret_value=False)
        sys_ap = self.parser.debug_system_ap()

        if cm33_ap == ApPermission.Allowed and sys_ap == ApPermission.Allowed:
            cm33_allowed = self.parser.debug_smart_allowed(
                'debug', 'oem_subsystem', 'cm33_0', ret_value=False
            )
            system_allowed = self.parser.debug_system_allowed()
            if cm33_allowed != system_allowed:
                self.add_msg(
                    "Due to common PC settings "
                    "'debug.oem_subsystem.cm33_0.allowed' and "
                    "'debug.system.allowed' values must be aligned"
                )

    def _is_debug_certificate_allowed(self) -> bool:
        """Checks whether any PSB3xxx debug AP requires a certificate"""
        allowed = (
            self.parser.debug_system_allowed(),
            self.parser.debug_smart_allowed(
                'debug', 'oem_subsystem', 'cm33_0', ret_value=False
            )
        )
        return CpuControlType.Certificate in allowed

    def _is_debug_key_missing(self) -> bool:
        """Checks whether debug key value is missing"""
        return not self.parser.field('debug', 'debug_key', 'value')
