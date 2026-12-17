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
from cbor import cbor
from ...mxs22.enums import (
    DebugFieldId, DebugSubSystem, DebugInstance, DebugField
)

DEBUG_OEM_ID = 0x14010001
REPROVISIONING_ID = 0x11010001
USER_CERTIFICATE_ID = 0x11010008


def oem_provisioning_asset_map(parser, **kwargs):
    """Gets protected and unprotected parts of the IFX
    provisioning packet
    @param parser: Policy parser object
    @param kwargs:
        :revoke: IFX key revocation certificate
    @return: Unprotected data, protected data, list of IDs that have to
    be represented as a CBOR blob
    """
    unprotected = {
        'ifx_oem_cert.value': {
            'id': 0x11010007,
            'value': _read_cert(kwargs.get('ifx_oem_cert'))
        },
        'ifx_key_revocation': {
            'id': 0x11010005,
            'value': _read_cert(kwargs.get('revoke'))
        }
    }

    subsystem = debug_policy(parser)
    protected = {
        'user_certificate.value': {
            'id': USER_CERTIFICATE_ID,
            'value': parser.user_certificate()
        },
        'debug.system.ap.value': {
            'id': 0x22000001,
            'value': parser.debug_system_ap(ret_value=True),
            'parent': DEBUG_OEM_ID
        },
        'debug.system.allowed.value': {
            'id': 0x22000002,
            'value': parser.debug_system_allowed(ret_value=True),
            'parent': DEBUG_OEM_ID
        },
        'debug.system.mmio.value': {
            'id': 0x22000003,
            'value': parser.debug_system_mmio(ret_value=True),
            'parent': DEBUG_OEM_ID
        },
        'debug.system.mpc_ppc_enable.value': {
            'id': 0x22000004,
            'value': parser.debug_system_mpc_ppc_enable(),
            'parent': DEBUG_OEM_ID
        },
        'debug.system.nvm.value': {
            'id': 0x22000005,
            'value': _embed_cbor(parser.debug_system_nvm()),
            'parent': DEBUG_OEM_ID
        },
        'debug.system.otp.value': {
            'id': 0x22000006,
            'value': _embed_cbor(parser.debug_system_otp()),
            'parent': DEBUG_OEM_ID
        },
        'debug.system.ram.value': {
            'id': 0x22000007,
            'value': _embed_cbor(parser.debug_system_ram()),
            'parent': DEBUG_OEM_ID
        },
        'debug.system.rom.value': {
            'id': 0x22000008,
            'value': _embed_cbor(parser.debug_system_rom()),
            'parent': DEBUG_OEM_ID
        },
        'debug.system.secure.value': {
            'id': 0x22000009,
            'value': parser.debug_system_secure(),
            'parent': DEBUG_OEM_ID
        },

        # Subsystem configuration position is critical for correct parsing
        # in the device. Do not change the order of these entries.
        **(subsystem if subsystem is not None else {}),

        'debug.rma.permission.value': {
            'id': 0x21030001,
            'value': parser.debug_rma_permission(),
            'parent': DEBUG_OEM_ID
        },
        'debug.debug_key.value': {
            'id': 0x21040001,
            'value': parser.debug_debug_key(),
            'parent': DEBUG_OEM_ID
        },
        'debug.listen_window.value': {
            'id': 0x21050001,
            'value': parser.listen_window(),
            'parent': DEBUG_OEM_ID
        },
        'debug.secure_boot.value': {
            'id': 0x21060001,
            'value': parser.secure_boot(),
            'parent': DEBUG_OEM_ID
        },
        'debug.blocked_pc.value': {
            'id': 0x21070001,
            'value': parser.blocked_pc(),
            'parent': DEBUG_OEM_ID
        },
        'reprovisioning.debug.cm33': {
            'id': 0x20000001,
            'value': parser.reprovisioning_debug_cm33(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.debug.system': {
            'id': 0x20000003,
            'value': parser.reprovisioning_debug_system(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.debug.rma': {
            'id': 0x20000004,
            'value': parser.reprovisioning_debug_rma(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.debug.debug_key': {
            'id': 0x20000005,
            'value': parser.reprovisioning_debug_debug_key(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.user_keys': {
            'id': 0x20000007,
            'value': parser.reprovisioning_user_keys(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.user_certificate': {
            'id': 0x20000008,
            'value': parser.reprovisioning_user_certificate(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.warm_boot': {
            'id': 0x20000009,
            'value': parser.reprovisioning_warm_boot(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.secure_boot': {
            'id': 0x2000000A,
            'value': parser.reprovisioning_secure_boot(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.listen_window': {
            'id': 0x2000000B,
            'value': parser.reprovisioning_listen_window(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.image_address': {
            'id': 0x2000000C,
            'value': parser.reprovisioning_image_address(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.blocked_pc': {
            'id': 0x2000000D,
            'value': parser.reprovisioning_blocked_pc(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.context': {
            'id': 0x2000000E,
            'value': parser.reprovisioning_context(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.boundary_scan': {
            'id': 0x2000000F,
            'value': parser.reprovisioning_boundary_scan(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.dfu': {
            'id': 0x20000010,
            'value': parser.reprovisioning_dfu(),
            'parent': REPROVISIONING_ID
        },
        'reprovisioning.drum_address': {
            'id': 0x20000011,
            'value': parser.reprovisioning_drum_address(),
            'parent': REPROVISIONING_ID
        },
        'oem_key_revocation.value': {
            'id': 0x11010006,
            'value': parser.oem_key_revocation()
        },
        'boundary_scan.value': {
            'id': 0x1101000A,
            'value': parser.boundary_scan()
        },
        'warm_boot.value': {
            'id': 0x1101000B,
            'value': parser.warm_boot()
        },
        'hib_ram_context': {
            'id': 0x1101000C,
            'value': parser.hib_ram_context()
        },
        'dfu': {
            'id': 0x1101000E,
            'value': parser.dfu()
        },
        'oem_bd_address': {
            'id': 0x1101000F,
            'value': parser.oem_bd_addr()
        },
        'oem_ext_bd_address': {
            'id': 0x11010010,
            'value': parser.oem_ext_bd_addr()
        },
        'clear_nvm.value': {
            'id': 0x11010011,
            'value': parser.clear_nvm()
        },
        'drum_address': {
            'id': 0x11010012,
            'value': parser.drum_address()
        }
    }
    cbor_blobs = [USER_CERTIFICATE_ID]

    return unprotected, protected, cbor_blobs

def debug_policy(pp):
    """Generates debug policy fields for all subsystems and instances"""
    debug_subsystems = [DebugSubSystem.oem_subsystem.name]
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

    fields = {}
    for subsystem in debug_subsystems:
        for instance in debug_instances:
            for field in debug_fields:
                value = pp_field_map[field]('debug', subsystem, instance)
                if value is not None:
                    key = f'debug.{subsystem}.{instance}.{field}.value'
                    fields[key] = {
                        'id': DebugFieldId(subsystem, instance, field).value,
                        'value': value,
                        'parent': DEBUG_OEM_ID
                    }

    return fields if fields else None

def _read_cert(cert):
    if cert:
        with open(cert, 'rb') as fp:
            return fp.read()
    return None


def _embed_cbor(value):
    if value is not None:
        return cbor.dumps(value)
    return None
