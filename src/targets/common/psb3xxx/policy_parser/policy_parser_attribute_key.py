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
import struct

from ...mxs22.custom_keys_packet import CustomKeysPacket
from ...policy_parser_primitives import PolicyParserPrimitives


class PolicyParserAttributeKeys(PolicyParserPrimitives):
    """Provides functionality for attributed key parsing"""

    def __init__(self, json, policy_dir):
        """Provides access to the main policy parser class members"""
        self.json = json
        self.policy_dir = policy_dir
        PolicyParserPrimitives.__init__(self, self.json, self.policy_dir)

    def ifx_subsys1_encryption_key_01(self):
        """Gets a value of ifx_subsys1_encryption_key_01 property"""
        key_0 = self.attribute_key('ifx_subsys1_encryption_key_01', 'key_0')
        key_1 = self.attribute_key('ifx_subsys1_encryption_key_01', 'key_1')
        return key_0 + key_1 if key_0 and key_1 else None

    def ifx_subsys2_encryption_key_01(self):
        """Gets a value of ifx_subsys2_encryption_key_01 property"""
        key_0 = self.attribute_key('ifx_subsys2_encryption_key_01', 'key_0')
        key_1 = self.attribute_key('ifx_subsys2_encryption_key_01', 'key_1')
        return key_0 + key_1 if key_0 and key_1 else None

    def ifx_subsys1_integrity_key_01(self):
        """Gets a value of ifx_subsys1_integrity_key_01 property"""
        key_0 = self.attribute_key('ifx_subsys1_integrity_key_01', 'key_0')
        key_1 = self.attribute_key('ifx_subsys1_integrity_key_01', 'key_1')
        return key_0 + key_1 if key_0 and key_1 else None

    def ifx_subsys2_integrity_key_01(self):
        """Gets a value of ifx_subsys2_integrity_key_01 property"""
        key_0 = self.attribute_key('ifx_subsys2_integrity_key_01', 'key_0')
        key_1 = self.attribute_key('ifx_subsys2_integrity_key_01', 'key_1')
        return key_0 + key_1 if key_0 and key_1 else None

    def ifx_rts_encr_key_01(self):
        """Gets a value of ifx_rts_encryption_key_01 property"""
        key_0 = self.attribute_key('ifx_rts_encr_key_01', 'key_0')
        key_1 = self.attribute_key('ifx_rts_encr_key_01', 'key_1')
        return key_0 + key_1 if key_0 and key_1 else None

    def ifx_rma_master_key_01(self):
        """Gets a value of ifx_rma_master_key_01 property"""
        key_0 = self.attribute_key('ifx_rma_master_key_01', 'key_0')
        key_1 = self.attribute_key('ifx_rma_master_key_01', 'key_1')
        return key_0 + key_1 if key_0 and key_1 else None

    def ifx_rts_integrity_key_01(self):
        """Gets a value of ifx_rts_integrity_key_01 property"""
        key_0 = self.attribute_key('ifx_rts_integrity_key_01', 'key_0')
        key_1 = self.attribute_key('ifx_rts_integrity_key_01', 'key_1')
        return key_0 + key_1 if key_0 and key_1 else None

    def ifx_revocation_key(self):
        """Gets a value of ifx_revocation_key property"""
        return self.attribute_key('ifx_revocation_key', 'value')

    def attribute_key(self, section, key_name):
        """Gets a list of PSA attributed keys and
        packs a key into a binary structure"""
        type_val = self.field(section, 'type', 'value')
        bits_val = self.int_field(section, 'bits', 'value')
        persistence = self.field(section, 'lifetime', 'persistence')
        location = self.field(section, 'lifetime', 'location')
        usage_val = self.field(section, 'policy', 'usage', 'value')
        alg_val = self.field(section, 'policy', 'alg', 'value')
        alg2_val = self.field(section, 'policy', 'alg2', 'value')
        kid_val = self.field(section, 'id', 'kid', 'value')
        owner_val = self.field(section, 'id', 'owner', 'value')
        key_bytes = self.bin_file_or_hex_string_field(section, key_name)

        if all(val not in (None, b'') for val in [
            type_val, bits_val, persistence, location, usage_val,
            alg_val, alg2_val,
            kid_val, owner_val, key_bytes]):
            key_type = CustomKeysPacket.key_type_field(type_val)
            key_lifetime = CustomKeysPacket.key_lifetime(persistence, location)
            key_usage = CustomKeysPacket.key_usage(usage_val)
            key_alg = CustomKeysPacket.key_algorithm(alg_val)
            key_alg2 = CustomKeysPacket.key_algorithm(alg2_val)
            key_id = CustomKeysPacket.key_id(kid_val)
            key_owner = CustomKeysPacket.key_owner(owner_val)

            key_structure = struct.pack(
                '<HHIIIIII', key_type, bits_val, key_lifetime, key_usage,
                key_alg, key_alg2, key_id, key_owner) + key_bytes
            return key_structure

        if all ([type_val, bits_val, key_bytes]):
            key_type = CustomKeysPacket.key_type_field(type_val)
            return struct.pack('<HH', key_type, bits_val) + key_bytes

        return None
