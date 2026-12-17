# (c) 2026, Infineon Technologies AG, or an affiliate of Infineon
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
"""XIP encryptor with AES-CCM (encryption key role ``XIP-AES-CCM``).

Each 32-byte chunk of the image is stored as 32 bytes of encrypted data
followed by its 16-byte tag (48 bytes in total). A logical address
therefore maps to the physical address ``base + (logical - base) * 3 / 2``,
where ``base`` is the start of the encrypted region.

The region starts at the slot offset. The MCUboot header is not
encrypted, because the bootloader reads it before it enables
decryption. The image body starts at the logical address
``base + header_size``, which is stored at ``base + header_size * 3 / 2``.
The bytes before it are filler and are never decrypted.
"""
from .cipher import Smif7Cipher
from .counter import CHUNK_SIZE
from ..xip_encryptor import XipEncryptor

__all__ = ['Smif7CcmXipEncryptor']


class Smif7CcmXipEncryptor(XipEncryptor):
    """Encrypts an image body with AES-CCM.

    ``initial_counter`` is the logical address of the image body (slot
    offset + header size). ``region_base`` is the start of the
    encrypted region (the slot offset). The same key is used for
    encryption and for the tags.

    The image is encrypted before it is signed. The ENCEC256 TLV is
    padded with 32 zero bytes: 177 bytes with HKDF, 161 bytes with
    KBKDFCMAC.
    """
    enctlv_padding = bytes(32)
    encrypt_before_sign = True

    def __init__(self, **kwargs):
        """
        @param region_base: Start of the encrypted region (the slot
            offset). Other arguments are passed to XipEncryptor
        """
        region_base = kwargs.pop('region_base', None)
        super().__init__(**kwargs)
        if region_base is None:
            raise ValueError('Encrypted region start is not specified')
        self.region_base = int(str(region_base), 0)
        body_offset = self.initial_counter - self.region_base
        if (self.region_base % CHUNK_SIZE or body_offset < 0
                or body_offset % CHUNK_SIZE):
            raise ValueError(
                f'AES-CCM requires the region start and the header '
                f'size to be {CHUNK_SIZE}-byte aligned')

    def encrypt(self, image, **kwargs) -> bytes:
        """Encrypts the image body and adds a tag after each 32-byte
        chunk.
        @param image: Image body
        @return: Data stored after the header: filler, then each
            encrypted chunk followed by its tag
        """
        cipher = Smif7Cipher(self.plainkey)
        data = bytes(image) + bytes(-len(image) % CHUNK_SIZE)
        start = self.initial_counter
        filler = self.physical_address(start, self.region_base) - start
        stored = bytearray(filler)
        for pos in range(0, len(data), CHUNK_SIZE):
            ciphertext, tag = cipher.ccm_encrypt_chunk(
                data[pos:pos + CHUNK_SIZE], start + pos, self.nonce)
            stored += ciphertext + tag

        if self.nonce_output:
            self.save_nonce()

        return bytes(stored)

    @staticmethod
    def physical_address(logical: int, region_base: int) -> int:
        """Converts a logical address to its physical address.
        @param logical: 32-byte aligned logical address
        @param region_base: Start of the encrypted region
        @return: Physical address of the stored chunk
        """
        return region_base + (logical - region_base) * 3 // 2
