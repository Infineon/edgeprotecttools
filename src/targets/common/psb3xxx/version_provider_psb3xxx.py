# (c) 2025-2026, Infineon Technologies AG, or an affiliate of Infineon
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
import logging

from ..mxs22.version_provider_mxs22 import VersionProviderMXS22

logger = logging.getLogger(__name__)


class VersionProviderPSB3xxx(VersionProviderMXS22):
    """
    This class encapsulates the routine for getting a version
    of different parts of the package
    """

    def print_fw_version(self, tool):
        """Prints FW version"""
        fw_version = self.target.silicon_data_reader.read_fw_version(tool)
        if fw_version:
            rom_boot = self.convert_fw_version(fw_version.rom_boot)
            rram_se_boot = self.convert_fw_version(fw_version.rram_boot)
            se_rt_services = self.convert_fw_version(fw_version.se_rt_services)

            self._print_fw_info(
                ROM_BOOT=rom_boot,
                RRAM_BOOT=rram_se_boot,
                S_RT_SERVICES=se_rt_services
            )
        else:
            logger.error('Failed to read firmware version')
