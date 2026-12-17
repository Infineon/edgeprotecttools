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
import os

from .policy_parser_debug import PolicyParserDebug
from .policy_parser_attribute_key import PolicyParserAttributeKeys
from ...mxs22.custom_keys_packet import CustomKeysPacket
from ..asset_enums import OTP_TYPE


class PolicyParserIfxProvisioning(PolicyParserDebug, PolicyParserAttributeKeys):
    """Provides functionality for searching data in the
    policy file"""

    def __init__(self, json, policy_dir):
        """Provides access to the main policy parser class members"""
        self.json = json
        self.policy_dir = policy_dir

        PolicyParserDebug.__init__(self, self.json, self.policy_dir)
        PolicyParserAttributeKeys.__init__(self, self.json, self.policy_dir)

    def device_id_to(self):
        """Gets a value of device_id_to property"""
        device_id_to = self.field('device_id_to', 'value')
        if device_id_to:
            family_id = int(
                device_id_to['family_id'], 16).to_bytes(2, byteorder='little')
            si_revision_id = int(
                device_id_to['si_revision_id'], 16).to_bytes(1,
                                                             byteorder='little')
            return family_id + si_revision_id
        return None

    def ifx_subsys1_integrity_key_revoc(self):
        """Gets a value of ifx_subsys1_integrity_key_revoc property"""
        return self.field('ifx_subsys1_integrity_key_revoc', 'value')

    def ifx_subsys1_encryption_key_revoc(self):
        """Gets a value of ifx_subsys1_encryption_key_revoc property"""
        return self.field('ifx_subsys1_encryption_key_revoc', 'value')

    def ifx_subsys2_integrity_key_revoc(self):
        """Gets a value of ifx_subsys2_integrity_key_revoc property"""
        return self.field('ifx_subsys2_integrity_key_revoc', 'value')

    def ifx_subsys2_encryption_key_revoc(self):
        """Gets a value of ifx_subsys2_encryption_key_revoc property"""
        return self.field('ifx_subsys2_encryption_key_revoc', 'value')

    def ifx_rts_encr_key_revoc(self):
        """Gets a value of ifx_rts_encryption_key_revoc property"""
        return self.field('ifx_rts_encr_key_revoc', 'value')

    def device_rt_cfg_public(self):
        """Gets a value of device_rt_cfg property"""
        return self.bytes_field('device_rt_cfg_public', 'value')

    def ram_app_nv_counter(self):
        """Gets a value of ram_app_nv_counter property"""
        return self.field('ram_app_nv_counter', 'value')

    def rma_trial_counter(self):
        """Gets a value of rma_trial_counter property"""
        return self.field('rma_trial_counter', 'value')

    def ifx_rma_master_key_revoc(self):
        """Gets a value of ifx_rma_master_key_rev property"""
        return self.field('ifx_rma_master_key_revoc', 'value')

    def recovery_agent_nv_cnt(self):
        """Gets a value of recovery_agent_nv_cnt property"""
        return self.field('recovery_agent_nv_cnt', 'value')

    def ifx_rts_nv_cnt(self):
        """Gets a value of ifx_rts_nv_cnt property"""
        return self.field('ifx_rts_nv_cnt', 'value')

    def next_boot_img_nv_cnt(self):
        """Gets a value of next_boot_img_nv_cnt property"""
        return self.field('next_boot_img_nv_cnt', 'value')

    def ifx_rts_integrity_key_revoc(self):
        """Gets a value of ifx_rts_integrity_key_revoc property"""
        return self.field('ifx_rts_integrity_key_revoc', 'value')

    def rts_ifx_keys(self, ret_value=False):
        """Gets a list of file contents in the rts_ifx_keys property
        @param ret_value: Returns actual value as a dictionary if True,
        otherwise CBOR packet
        @return: CBOR packet or dictionary
        """
        keys = self.field('rts_ifx_keys', 'value')
        filled_in = []
        if keys:
            for key in keys:
                if not all(v['value'] is None for v in key.values()):
                    if not os.path.isabs(key['key']['value']):
                        key['key']['value'] = os.path.abspath(
                            os.path.join(self.policy_dir, key['key']['value'])
                        )
                    filled_in.append(key)
        if filled_in:
            if ret_value:
                return filled_in
            return CustomKeysPacket.create(filled_in)
        return None

    def device_id_mpn(self):
        """Gets a value of device_id_mpn property"""
        device_id_mpn = self.field('device_id_mpn', 'value')
        if device_id_mpn:
            silicon_id = int(
                device_id_mpn['silicon_id'], 16).to_bytes(2, byteorder='little')
            return silicon_id
        return None

    def target_lcs(self):
        """Gets a value of target_lcs property"""
        lcs = self.hex_field('target_lcs', 'value')
        return lcs.to_bytes(4, byteorder='little') if lcs else lcs

    def bt_wounding(self):
        """Gets a value of bt_wounding property"""
        wound_cs = self.field('bt_wounding', 'cs_wounding', 'value')
        wound_15_4 = self.field('bt_wounding', '15_4_wounding', 'value')
        if wound_cs is None and wound_15_4 is None:
            return None
        return int(bool(wound_cs)) | (int(bool(wound_15_4)) << 1)

    def otp_type(self, ret_value=True):
        """Gets a value of otp_type property"""
        return self.enum_field(OTP_TYPE, ret_value, 'otp_type', 'value')

    def bd_address(self):
        """Gets the value of bd_address as packed little-endian bytes"""
        return self.mac_address('bd_address', 6)

    def ext_bd_address(self):
        """Gets the value of ext_bd_address as packed little-endian bytes"""
        return self.mac_address('ext_bd_address', 8)
