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
import os
import struct
from typing import Union

from ..asset_enums import ListenWindow, SecureBoot, BlockedPC, WarmBoot
from ...mxs22.custom_keys_packet import CustomKeysPacket
from ...policy_parser_primitives import PolicyParserPrimitives
from ...mxs22 import asset_enums as enums
from .....core.key_handlers import load_public_key
from .....core.key_handlers.ec_handler import ECHandler

logger = logging.getLogger(__name__)


class PolicyParserDebug(PolicyParserPrimitives):
    """Provides functionality for searching data in the policy file"""

    def __init__(self, json, policy_dir):
        """Provides access to the main policy parser class members"""
        self.json = json
        self.policy_dir = policy_dir
        PolicyParserPrimitives.__init__(self, self.json, self.policy_dir)

    def wounding(self):
        """Gets a combination of wounding and bless_wounding properties"""
        wound = self._wounding(['wounding', 'value'])
        bt_hw = self._wounding(['bless_wounding', 'hw_value'])
        bt_sw = self._wounding(['bless_wounding', 'sw_value'])
        if wound is None and bt_hw is None and bt_sw is None:
            return None
        w_device = wound if wound is not None and len(wound) == 4 else bytes(4)
        w_bt_hw = bt_hw if bt_hw is not None and len(bt_hw) == 4 else bytes(4)
        w_bt_sw = bt_sw if bt_sw is not None and len(bt_sw) == 4 else bytes(4)
        return w_device + w_bt_hw + w_bt_sw

    def _wounding(self, props):
        """Gets a value of wounding.value property"""
        wounding = self.field(*props)
        result = b''
        if wounding:
            try:
                result = bytes.fromhex(wounding)
            except ValueError:
                result = int(wounding, 16).to_bytes(4, byteorder='little')
        return result if result else None

    def debug_smart_ap(self, *args, ret_value=True):
        """Gets a value of debug.*.ap property
        @param ret_value: Returns value if True, otherwise enum object
        @return: Enum object or its value
        """
        return self.enum_field(enums.ApPermission, ret_value,
                               *args, 'ap', 'value')

    def debug_smart_allowed(self, *args, ret_value=True):
        """Gets a value of debug.*.allowed property
        @param ret_value: Returns value if True, otherwise enum object
        @return: Enum object or its value
        """
        return self.enum_field(enums.CpuControlType, ret_value,
                               *args, 'allowed', 'value')

    def debug_smart_dbgen(self, *args):
        """Gets a value of debug.*.dbgen property"""
        return self.field(*args, 'dbgen', 'value')

    def debug_smart_niden(self, *args):
        """Gets a value of debug.*.niden property"""
        return self.field(*args, 'niden', 'value')

    def debug_smart_spiden(self, *args):
        """Gets a value of debug.*.spiden property"""
        return self.field(*args, 'spiden', 'value')

    def debug_smart_spniden(self, *args):
        """Gets a value of debug.*.spniden property"""
        return self.field(*args, 'spniden', 'value')

    def debug_smart_secure(self, *args):
        """Gets a value of debug.*.secure property"""
        return self.field(*args, 'secure', 'value')

    def debug_debug_key(self):
        """Gets a value of debug.debug_key property
        @return: debug key as raw bytes
        """
        key_value = self.field('debug', 'debug_key', 'value')

        if not key_value:
            return None
        if os.path.isabs(key_value):
            key_path = key_value
        else:
            key_path = os.path.join(self.policy_dir, key_value)

        if os.path.isfile(key_path):
            key_value = ECHandler.raw_format(load_public_key(key_path))
        else:
            try:
                key_value = bytes.fromhex(key_value)
            except ValueError as e:
                raise ValueError("Neither an existing file nor a valid "
                                 "hexadecimal number was found in the policy "
                                 "'debug_key' property") from e

        key_type = CustomKeysPacket.key_type_field('ECC_PUBLIC_KEY')
        key_len = self.int_field('debug', 'debug_key', 'bits', 'value')
        key_info = struct.pack('<HH', key_type, key_len)
        return key_info + key_value

    def listen_window(self, ret_value=True) -> Union[ListenWindow, int]:
        """Gets a value of the oem_policy.listen_window property
        @param ret_value: Returns value if True, otherwise enum object
        @return: The enum object or its value
        """
        return self.enum_field(ListenWindow, ret_value, 'debug', 'listen_window', 'value')

    def memory_range_field(self, *args):
        """Gets a value of memory range field
        @return: memory range value
        """
        value = self.field(*args)
        if value:
            value = [[int(addr, 0), int(size, 0)] for addr, size in value]
        else:
            value = None
        return value

    def secure_boot(self, ret_value=True):
        """Gets a value of secure_boot.value property"""
        return self.enum_field(SecureBoot, ret_value, 'debug', 'secure_boot', 'value')

    def blocked_pc(self):
        """Gets a value of blocked_pc property"""
        blocked_pc = self.field('debug', 'blocked_pc', 'value')
        if blocked_pc is None:
            return None
        if not blocked_pc:
            return 0

        blocked_value = 0
        for itm in blocked_pc:
            pc_itm = itm.strip().upper()
            try:
                blocked_value |= BlockedPC[pc_itm].value
            except KeyError as e:
                raise ValueError(f"Invalid value '{pc_itm}'") from e
        return blocked_value

    def warm_boot(self, ret_value=True):
        """Gets a value of warm_boot.value property"""
        return self.enum_field(WarmBoot, ret_value, 'warm_boot', 'value')
