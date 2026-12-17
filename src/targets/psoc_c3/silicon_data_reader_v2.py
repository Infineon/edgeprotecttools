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
from ..common.mxs40sv2.enums import LifecycleStage
from .silicon_data_reader import SiliconDataReaderPsocC3


class SiliconDataReaderPsocC3V2(SiliconDataReaderPsocC3):
    """Read silicon data for PSOC C3 version 2 targets."""

    def read_lifecycle_stage(self, tool):
        """Read the effective lifecycle stage from eFuse and SFlash"""
        lcs = tool.read32(self.target.register_map.BOOTROW)
        lcs = LifecycleStage(lcs & 0xFFFF)
        if lcs in (LifecycleStage.NORMAL_PROVISIONED, LifecycleStage.SECURE):
            return tool.read32(self.target.register_map.BOOTROW_SFLASH)
        return lcs
