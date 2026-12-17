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
from functools import partial

from .....core.dependecy_validator import DependencyValidator


class OemReqsValidatorPSB3xxxV1(DependencyValidator):
    """Validator for the required policy fields when the
    IFX OEM certificate is specified"""

    def validate(self, **kwargs):
        """Run debug section validator."""

        # Skip validation if IFX OEM certificate is not specified.
        if kwargs.get("ifx_oem_cert") is None:
            return

        mandatory = (
            partial(
                self.parser.debug_smart_ap,
                "debug",
                "oem_subsystem",
                "cm33_0",
            ),
            partial(
                self.parser.debug_smart_allowed,
                "debug",
                "oem_subsystem",
                "cm33_0",
            ),
            partial(
                self.parser.debug_smart_dbgen,
                "debug",
                "oem_subsystem",
                "cm33_0",
            ),
            partial(
                self.parser.debug_smart_niden,
                "debug",
                "oem_subsystem",
                "cm33_0",
            ),
            partial(
                self.parser.debug_smart_spiden,
                "debug",
                "oem_subsystem",
                "cm33_0",
            ),
            partial(
                self.parser.debug_smart_spniden,
                "debug",
                "oem_subsystem",
                "cm33_0",
            ),
            partial(
                self.parser.debug_smart_secure,
                "debug",
                "oem_subsystem",
                "cm33_0",
            ),
            self.parser.debug_system_ap,
            self.parser.debug_system_allowed,
            self.parser.debug_system_mmio,
            self.parser.debug_system_mpc_ppc_enable,
            self.parser.debug_system_secure,
            self.parser.debug_rma_permission,
            self.parser.debug_debug_key,
            self.parser.listen_window,
            self.parser.secure_boot,
            self.parser.reprovisioning_debug_cm33,
            self.parser.reprovisioning_debug_system,
            self.parser.reprovisioning_debug_rma,
            self.parser.reprovisioning_debug_debug_key,
            self.parser.reprovisioning_warm_boot,
            self.parser.reprovisioning_secure_boot,
            self.parser.reprovisioning_listen_window,
            self.parser.reprovisioning_blocked_pc,
            self.parser.reprovisioning_context,
            self.parser.reprovisioning_boundary_scan,
            self.parser.oem_key_revocation,
            self.parser.boundary_scan,
            self.parser.warm_boot,
            self.parser.hib_ram_context,
        )

        self._validate_mandatory_fields(mandatory)

    def _validate_mandatory_fields(self, methods):
        """Add an info message for each mandatory policy field that is missing"""

        for method in methods:
            if method() is None:
                method_name = (
                    method.func.__name__
                    if isinstance(method, partial)
                    else method.__name__
                )
                self.add_msg(f"Incomplete policy. Missing '{method_name}'")
