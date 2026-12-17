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

from .token_template_parser import TokenTemplateParserPSB3xxx
from .token_validator import TokenJsonValidator
from ...mxs22 import TokenMXS22
from .....core.cose import Cose
from .....core.enums import ValidationStatus

logger = logging.getLogger(__name__)


class TokenPSB3xxx(TokenMXS22):
    """Create: debug, transit to RMA and open RMA token"""

    def create(self, template, key, kid=None, output=None, **kwargs):
        """
        Creates signed custom binary or COSE token from the template
        @param template: Path to the token template in JSON format
        @param key: Private key to sign the token
        @param kid: Key ID
        @param output: The token binary output file
        """
        cert_parser = TokenTemplateParserPSB3xxx(template)
        token_type = cert_parser.template.get('token_type')
        if not token_type:
            logger.error("Invalid file structure: '%s'",
                         os.path.abspath(template))
            logger.error("Missing 'token_type' property")
            return False
        if token_type not in ('debug', 'debug_ifx',
                              'transit_to_rma',
                              'open_rma', 'revoke'):
            logger.error("Invalid token type: '%s'", token_type)
            return False
        json_validator = TokenJsonValidator(cert_parser)
        validation_status = json_validator.validate(token_type)
        if validation_status != ValidationStatus.OK:
            return False
        token_fields = cert_parser.parse_template(token_type)
        if token_type == 'revoke':
            algorithm = kwargs.get('algorithm')
            if key:
                token = Cose.cose_sign1(token_fields, key, kid=kid)
            elif algorithm:
                token = Cose.prepare_hsm_sign1(token_fields, algorithm)
            else:
                logger.error("Missing 'key' or 'algorithm' option "
                             "for signing revocation token")
                return False
        else:
            payload = b''.join(v for v in token_fields.values())
            token = self.sign_token(payload, key) if key else payload
        if output:
            self.save_token(token, token_type, output)
        return token

    @staticmethod
    def save_token(cert, token_type, path):
        """Saves token to a file"""
        token_types = {
            'debug': 'OEM Debug',
            'debug_ifx': ' IFX Debug',
            'transit_to_rma': 'Transition to RMA',
            'open_rma': 'Open RMA',
            'revoke': 'Revoke'
        }
        dir_name = os.path.dirname(path)
        if dir_name:
            os.makedirs(dir_name, exist_ok=True)
        path = os.path.abspath(path)
        with open(path, 'wb') as f:
            f.write(cert)

        if token_type:
            logger.info('%s token created (%s)', token_types[token_type], path)
        else:
            logger.info('Token created (%s)', path)
