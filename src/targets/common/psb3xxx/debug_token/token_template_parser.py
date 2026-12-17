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
import struct

from ..asset_enums import IfxKeyRevocation
from ...mxs22.asset_enums import ApPermissionDebugToken, MMIOPart
from ...mxs22.debug_token import TokenTemplateParserMXS22

logger = logging.getLogger(__name__)


class TokenTemplateParserPSB3xxx(TokenTemplateParserMXS22):
    """Parse debug token, transition to RMA token, open RMA token"""

    def parse_template(self, _):
        """Parses token template"""

        token_type = self.template.get('token_type')
        if token_type == 'transit_to_rma':
            token = self.parse_rma_token()
        elif token_type == 'open_rma':
            token = self.parse_open_rma_token()
        elif token_type in ('debug', 'debug_ifx'):
            token = self.parse_debug_token()
        elif token_type == 'revoke':
            token = self.parse_revoke()
        else:
            raise ValueError(f"Invalid token type '{token_type}'")
        return token

    def parse_debug_token(self):
        """Generates debug token"""
        token = {
            'version': self.parse_version(),
            'owner': self.parse_owner(),
            'device_id': self.parse_device_id(),
            'silicon_id': self.parse_silicon_id(),
            'reserved_3': bytes(3),
            'control_word': self.debug_token_control_word(),
            'die_id_min': self.parse_die_id('min'),
            'die_id_max': self.parse_die_id('max')
        }
        return token

    def owner(self):
        """Returns owner field"""
        return self.hex_field('owner')

    def parse_owner(self):
        """Parse owner field"""
        owner = self.owner()
        return struct.pack('<L', owner)

    def token_type(self):
        """Returns token type"""
        return self.field('token_type')

    def debug_token_control_word(self) -> bytes:
        """Generates control_word data for debug token"""
        mmio = self.debug_token_control_word_mmio()
        cm33_0 = self.debug_token_control_word_cm33_0()
        bless = self.debug_token_control_word_bless()
        memory_region = self.debug_token_control_word_memory_region('system')

        return cm33_0 + bless + mmio + memory_region

    def debug_token_control_word_mmio(self) -> bytes:
        """Generates control_word data for debug token"""
        mmio = self.parse_system_mmio('control_word', 'system', 'mmio').value
        control_word = struct.pack('<I', mmio)
        return control_word

    def debug_token_control_word_memory_region(self, *args) -> bytes:
        """Generates control_word data for memory region"""
        rom = self.parse_memory_region(
            'control_word', *args, 'rom', max_regions=6
        )
        nvm = self.parse_memory_region(
            'control_word', *args, 'nvm', max_regions=6
        )
        otp = self.parse_memory_region(
            'control_word', *args, 'otp', max_regions=6
        )
        ram = self.parse_memory_region(
            'control_word', *args, 'ram', max_regions=6
        )

        return rom + nvm + otp + ram

    def debug_token_control_word_cm33_0(self) -> bytes:
        """Generates control_word data for debug token"""
        sys_ap = self.ctrl_word_permission_field('system', 'ap').value
        sys_ap_secure = self.ctrl_word_bool_field('system', 'secure')
        cm33_0_ap = self.ctrl_word_permission_field('cm33_0', 'ap').value
        cm33_0_dbg = self.ctrl_word_bool_field('cm33_0', 'dbgen')
        cm33_0_nid = self.ctrl_word_bool_field('cm33_0', 'niden')
        cm33_0_spid = self.ctrl_word_bool_field('cm33_0', 'spiden')
        cm33_0_spnid = self.ctrl_word_bool_field('cm33_0', 'spniden')
        cm33_0_secure = self.ctrl_word_bool_field('cm33_0', 'secure')

        control_word_cm33 = (
                sys_ap_secure << 14 |
                cm33_0_secure << 12 |
                cm33_0_spnid << 7 |
                cm33_0_spid << 6 |
                cm33_0_nid << 5 |
                cm33_0_dbg << 4 |
                sys_ap << 2 |
                cm33_0_ap << 0
        )

        return struct.pack('<I', control_word_cm33)

    def debug_token_control_word_bless(self) -> bytes:
        """Generates control_word data for debug token"""
        bless_ap = self.ctrl_word_permission_field('bless', 'ap')
        bless_enable = int(
            bless_ap == ApPermissionDebugToken['Enabled']
        )
        bless_disable = int(
            bless_ap == ApPermissionDebugToken['Permanently Disabled']
        )

        control_word_bless = (
            bless_disable << 16 |
            bless_enable << 0
        )

        return struct.pack('<I', control_word_bless)

    def open_rma_token_control_word(self):
        """Generates control_word data for open RMA token"""
        data = 0
        return struct.pack('<I', data)

    def parse_system_mmio(self, *args):
        """Get value of specified control_word field"""
        value = self.field(*args)
        return MMIOPart[str(value)]

    def parse_memory_region(self, *args, **kwargs) -> bytes:
        """Get value of specified control_word field"""
        max_regions = kwargs.get('max_regions', 0)

        field = self.field(*args)
        if not field:
            field = []

        flattened = [int(str(v), 0) for item in field for v in item]
        length = len(flattened) // 2
        value = [length] + flattened + [0] * ((max_regions - length) * 2)

        return struct.pack('<' + 'I' * (max_regions * 2 + 1), *value)

    def parse_revoke(self):
        """Generates token word"""
        revoke_data = self.field('revoke')
        if not revoke_data:
            raise ValueError('Revoke data is not provided')

        revoke = sum(value for item, value in IfxKeyRevocation.items() if
                     revoke_data.get(item))
        if revoke == 0:
            logger.warning('Revocation data has no significant value')

        return struct.pack('<L', revoke)
