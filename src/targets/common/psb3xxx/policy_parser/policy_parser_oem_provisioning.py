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
import os.path

from .policy_parser_attribute_key import PolicyParserAttributeKeys
from .policy_parser_debug import PolicyParserDebug
from .policy_parser_reprovisioning import PolicyParserReprovisioning
from ...mxs22.custom_keys_packet import CustomKeysPacket
from ...mxs22 import asset_enums as enums
from ..asset_enums import DFU


class PolicyParserOemProvisioning(
    PolicyParserDebug,
    PolicyParserReprovisioning,
    PolicyParserAttributeKeys
):
    """Provides functionality for searching data in the policy file"""

    def __init__(self, json, policy_dir):
        """Provides access to the main policy parser class members"""
        self.json = json
        self.policy_dir = policy_dir

        PolicyParserDebug.__init__(self, self.json, self.policy_dir)
        PolicyParserReprovisioning.__init__(self, self.json, self.policy_dir)
        PolicyParserAttributeKeys.__init__(self, self.json, self.policy_dir)

    def ifx_oem_cert(self):
        """Gets a value of ifx_oem_cert property"""
        return self.bin_file_field('ifx_oem_cert', 'value')

    def user_certificate(self):
        """Gets a list of file contents in the user_certificate property"""
        return self.bin_file_list_field('user_certificate', 'value')

    def user_keys(self, ret_value=False):
        """Gets a list of file contents in the user_keys property
        @param ret_value: Returns actual value as a dictionary if True,
        otherwise CBOR packet
        @return: CBOR packet or dictionary
        """
        keys = self.field('user_keys', 'value')
        filled_in = []
        if keys:
            for key in keys:
                if not all(v['value'] is None for v in key.values()):
                    if not os.path.isabs(key['key']['value']):
                        key['key']['value'] = os.path.abspath(
                            os.path.join(self.policy_dir, key['key']['value']))
                    filled_in.append(key)
        if filled_in:
            if ret_value:
                return filled_in
            return CustomKeysPacket.create(filled_in)
        return None

    def oem_key_revocation(self):
        """Gets a value of oem_key_revocation.value property"""
        return self.field('oem_key_revocation', 'value')

    def boundary_scan(self):
        """Gets a value of boundary_scan.value property"""
        return self.field('boundary_scan', 'value')

    def clear_nvm(self):
        """Gets a value of clear_nvm.value property"""
        return self.field('clear_nvm', 'value')

    def drum_address(self):
        """Gets a value of drum_address.drum_address property"""
        return self.int_field('drum_address', 'value')

    def debug_system_ap(self, ret_value=False):
        """Gets a value of debug.system.ap property
        @param ret_value: Returns value if True, otherwise enum object
        @return: Enum object or its value
        """
        return self.enum_field(enums.ApPermission, ret_value,
                               'debug', 'system', 'ap', 'value')

    def debug_system_allowed(self, ret_value=False):
        """Gets a value of debug.system.allowed property
        @param ret_value: Returns value if True, otherwise enum object
        @return: Enum object or its value
        """
        return self.enum_field(enums.CpuControlType, ret_value,
                               'debug', 'system', 'allowed', 'value')

    def debug_system_mpc_ppc_enable(self):
        """Gets a value of debug.system.mpc_ppc_enable property"""
        return self.field('debug', 'system', 'mpc_ppc_enable', 'value')

    def debug_system_mmio(self, ret_value=False):
        """Gets a value of debug.system.mmio property
        @param ret_value: Returns value if True, otherwise enum object
        @return: Enum object or its value
        """
        return self.enum_field(enums.MMIOPart, ret_value,
                               'debug', 'system', 'mmio', 'value')

    def debug_system_nvm(self):
        """Gets a value of debug.system.nvm property"""
        return self.memory_range_field('debug', 'system', 'nvm', 'value')

    def debug_system_otp(self):
        """Gets a value of debug.system.otp property"""
        return self.memory_range_field('debug', 'system', 'otp', 'value')

    def debug_system_ram(self):
        """Gets a value of debug.system.ram property"""
        return self.memory_range_field('debug', 'system', 'ram', 'value')

    def debug_system_rom(self):
        """Gets a value of debug.system.rom property"""
        return self.memory_range_field('debug', 'system', 'rom', 'value')

    def debug_system_secure(self):
        """Gets a value of debug.system.secure property"""
        return self.field('debug', 'system', 'secure', 'value')

    def debug_rma_permission(self):
        """Gets a value of debug.rma.permission property"""
        return self.field('debug', 'rma', 'permission', 'value')

    def hib_ram_context(self):
        """Gets a value of hib_ram_context property"""
        base_addr = self.int_field('hib_ram_context', 'base_addr', 'value')
        addr_list = self.field('hib_ram_context', 'addr_list', 'value')

        if base_addr is None and addr_list is None:
            return None

        if base_addr is None or addr_list is None:
            raise ValueError(
                "Both 'base_addr' and 'addr_list' values "
                "must be specified in 'hib_ram_context' property")

        hib_ram_value = base_addr.to_bytes(4, 'little') + len(
            addr_list).to_bytes(4, 'little')
        for addr in addr_list:
            hib_ram_value += int(addr, 0).to_bytes(4, 'little')

        return hib_ram_value

    def dfu(self, ret_value=True):
        """Gets a value of dfu property"""
        return self.enum_field(DFU, ret_value, 'dfu', 'value')

    def oem_bd_addr(self):
        """Gets the value of oem_bd_address as packed little-endian bytes."""
        return self.mac_address('oem_bd_address', 6)

    def oem_ext_bd_addr(self):
        """Gets the value of oem_ext_bd_address as packed little-endian bytes."""
        return self.mac_address('oem_ext_bd_address', 8)
