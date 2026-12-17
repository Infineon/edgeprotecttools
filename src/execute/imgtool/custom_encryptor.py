# (c) 2022-2026, Infineon Technologies AG, or an affiliate of Infineon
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
from abc import ABCMeta, abstractmethod


class CustomEncryptor(metaclass=ABCMeta):
    """
    The interface that must be implemented by the class providing custom
    encryption algorithm
    """

    plainkey = None

    #: Padding added to the end of the encryption key TLV (ENCEC256)
    enctlv_padding = b''

    #: If True, the image is encrypted first and then hashed and
    #: signed, so the signature covers the encrypted image
    encrypt_before_sign = False

    @abstractmethod
    def __init__(self, **kwargs):
        """ Creates an instance of custom encryptor class """

    @abstractmethod
    def encrypt(self, image, **kwargs) -> bytes:
        """ Encrypts the image with a custom algorithm """
