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
from ..mxs22.si_data_reader.si_data_reader_mxs22_v2 import (
    SiliconDataReaderMxs22V2)


class SiliconDataReaderPsb3xxx(SiliconDataReaderMxs22V2):
    """ Implements reading data from the PSB3xxx devices """
    def __init__(self, target):
        super().__init__(target)
        self.fixed_read_addr = True
