# (c) 2024-2026, Infineon Technologies AG, or an affiliate of Infineon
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
from .encryptor_aes import EncryptorAES
from .xip_encryptor import XipEncryptor
from .smif7 import Smif7CcmXipEncryptor

#: XIP encryption key roles (``--enckey-role``) and their encryptors
XIP_ENCRYPTORS = {
    'xip-aes-ctr': XipEncryptor,
    'xip-aes-ccm': Smif7CcmXipEncryptor,
}

#: Other names of the XIP encryption key roles
XIP_ROLE_ALIASES = {
    'xip': 'xip-aes-ctr',
}

#: All accepted XIP encryption key role names
XIP_ROLES = tuple(XIP_ROLE_ALIASES) + tuple(XIP_ENCRYPTORS)


def xip_role(role: str) -> str:
    """Converts an XIP encryption key role or its alias to the main
    role name
    @param role: Encryption key role name (case-insensitive)
    @return: XIP role name, or None if it is not an XIP role
    """
    name = str(role).lower()
    name = XIP_ROLE_ALIASES.get(name, name)
    return name if name in XIP_ENCRYPTORS else None


def xip_encryptor_class(role: str) -> type:
    """Gets the XIP encryptor class for an encryption key role
    @param role: XIP encryption key role name or alias
    @return: Encryptor class
    """
    name = xip_role(role)
    if name is None:
        raise ValueError(
            f"Unsupported XIP encryption key role '{role}'. "
            f"Supported roles: {', '.join(XIP_ROLES)}")
    return XIP_ENCRYPTORS[name]
