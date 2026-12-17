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
from ...mxs22.enums import (
    DebugFieldId, DebugSubSystem, DebugInstance, DebugField
)

RTS_IFX_KEYS_ID = 0x1001002C
DEBUG_IFX_ID = 0x14010002


def ifx_provisioning_asset_map(parser):
    """Gets protected and unprotected parts of the IFX
    provisioning packet
    @param parser: Policy parser object
    @return: Unprotected data, protected data, list of IDs that have to
    be represented as a CBOR blob
    """

    def debug_policy(pp):

        debug_subsystems = [i.name for i in DebugSubSystem]
        debug_instances = [i.name for i in DebugInstance]
        debug_fields = [i.name for i in DebugField]
        pp_field_map = {
            'ap': pp.debug_smart_ap,
            'allowed': pp.debug_smart_allowed,
            'dbgen': pp.debug_smart_dbgen,
            'niden': pp.debug_smart_niden,
            'spiden': pp.debug_smart_spiden,
            'spniden': pp.debug_smart_spniden,
            'secure': pp.debug_smart_secure
        }

        fields = {
            f'debug.{subsystem}.{instance}.{field}.value': {
                'id': DebugFieldId(subsystem, instance, field).value,
                'value': pp_field_map[field]('debug', subsystem, instance),
                'parent': DEBUG_IFX_ID
            }
            for subsystem in debug_subsystems
            for instance in debug_instances
            for field in debug_fields
        }

        return fields if fields else None

    debug = debug_policy(parser)

    unprotected = {}
    protected = {
        **debug,
        'device_id_to': {
            'id': 0x1001000C,
            'value': parser.device_id_to()
        },
        'ifx_subsys1_integrity_key_01': {
            'id': 0x1001002D,
            'value': parser.ifx_subsys1_integrity_key_01()
        },
        'ifx_subsys1_integrity_key_revoc': {
            'id': 0x1001002E,
            'value': parser.ifx_subsys1_integrity_key_revoc()
        },
        'ifx_subsys1_encryption_key_01': {
            'id': 0x1001002F,
            'value': parser.ifx_subsys1_encryption_key_01()
        },
        'ifx_subsys1_encryption_key_revoc': {
            'id': 0x10010030,
            'value': parser.ifx_subsys1_encryption_key_revoc()
        },
        'ifx_subsys2_integrity_key_01': {
            'id': 0x10010031,
            'value': parser.ifx_subsys2_integrity_key_01()
        },
        'ifx_subsys2_integrity_key_revoc': {
            'id': 0x10010032,
            'value': parser.ifx_subsys2_integrity_key_revoc()
        },
        'ifx_subsys2_encryption_key_01': {
            'id': 0x10010033,
            'value': parser.ifx_subsys2_encryption_key_01()
        },
        'ifx_subsys2_encryption_key_revoc': {
            'id': 0x10010034,
            'value': parser.ifx_subsys2_encryption_key_revoc()
        },
        'ifx_rts_encr_key_01': {
            'id': 0x1001000f,
            'value': parser.ifx_rts_encr_key_01()
        },
        'ifx_rts_encr_key_revoc': {
            'id': 0x10010015,
            'value': parser.ifx_rts_encr_key_revoc()
        },
        'device_rt_cfg_public.value': {
            'id': 0x1001001C,
            'value': parser.device_rt_cfg_public()
        },
        'ram_app_nv_counter.value': {
            'id': 0x10010005,
            'value': parser.ram_app_nv_counter()
        },
        'rma_trial_counter.value': {
            'id': 0x10010013,
            'value': parser.rma_trial_counter()
        },
        'ifx_rma_master_key_01.value': {
            'id': 0x10010017,
            'value': parser.ifx_rma_master_key_01()
        },
        'ifx_rma_master_key_revoc.value': {
            'id': 0x10010019,
            'value': parser.ifx_rma_master_key_revoc()
        },
        'ifx_revocation_key.value': {
            'id': 0x1001001B,
            'value': parser.ifx_revocation_key()
        },
        'wounding.value': {
            'id': 0x10010006,
            'value': parser.wounding()
        },
        'ifx_debug_key.value': {
            'id': 0x21040001,
            'value': parser.debug_debug_key(),
            'parent': DEBUG_IFX_ID
        },
        'recovery_agent_nv_cnt.value': {
            'id': 0x10010037,
            'value': parser.recovery_agent_nv_cnt()
        },
        'ifx_rts_nv_cnt.value': {
            'id': 0x10010001,
            'value': parser.ifx_rts_nv_cnt()
        },
        'ifx_rts_integrity_key_01': {
            'id': 0x10010009,
            'value': parser.ifx_rts_integrity_key_01()
        },
        'ifx_rts_integrity_key_revoc': {
            'id': 0x1001001A,
            'value': parser.ifx_rts_integrity_key_revoc()
        },
        'rts_ifx_keys': {
            'id': RTS_IFX_KEYS_ID,
            'value': parser.rts_ifx_keys()
        },
        'device_id_mpn': {
            'id': 0x10010021,
            'value': parser.device_id_mpn()
        },
        'target_lcs.value': {
            'id': 0x10010014,
            'value': parser.target_lcs()
        },
        'debug.listen_window.value': {
            'id': 0x21050001,
            'value': parser.listen_window(),
            'parent': DEBUG_IFX_ID
        },
        'next_boot_img_nv_cnt.value': {
            'id': 0x10010038,
            'value': parser.next_boot_img_nv_cnt()
        },
        'debug.secure_boot.value': {
            'id': 0x21060001,
            'value': parser.secure_boot()
        },
        'debug.blocked_pc.value': {
            'id': 0x21070001,
            'value': parser.blocked_pc()
        },
        'warm_boot.value': {
            'id': 0x1101000B,
            'value': parser.warm_boot()
        },
        'bt_wounding.value': {
            'id': 0x10010039,
            'value': parser.bt_wounding()
        },
        'btss_otp_type.value': {
            'id': 0x1001003A,
            'value': parser.otp_type()
        },
        'bd_addr.value': {
            'id': 0x1001003B,
            'value': parser.bd_address()
        },
        'ext_bd_addr.value': {
            'id': 0x1001003C,
            'value': parser.ext_bd_address()
        }
    }

    cbor_blobs = [RTS_IFX_KEYS_ID]

    return unprotected, protected, cbor_blobs
