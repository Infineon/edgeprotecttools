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
"""AES-128 CCM cipher for XIP encryption.

Each 32-byte chunk is encrypted as one CCM message with a 13-byte nonce,
a 16-byte tag and no associated data. The hardware keeps 128-bit values
in little-endian order, so each 16-byte block in memory is the AES block
with its bytes reversed. The same key is used for encryption and for
the tag.
"""
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from .counter import AES_BLOCK_SIZE, CHUNK_SIZE, Smif7Counter

__all__ = ['Smif7Cipher', 'TAG_SIZE', 'CCM_NONCE_SIZE']

TAG_SIZE = 16
CCM_NONCE_SIZE = 13
_KEY_SIZE = 16


class Smif7Cipher:
    """Encrypts and decrypts 32-byte chunks with AES-CCM."""
    def __init__(self, key: bytes):
        """
        @param key: 16-byte AES key
        """
        if len(key) != _KEY_SIZE:
            raise ValueError(
                f'AES-CCM supports only {_KEY_SIZE}-byte (AES-128) keys, '
                f'got {len(key)} bytes')
        self._aesccm = AESCCM(key, tag_length=TAG_SIZE)

    def ccm_encrypt_chunk(self, plaintext: bytes, address: int,
                          nonce: bytes) -> tuple[bytes, bytes]:
        """Encrypts one 32-byte chunk and calculates its tag.
        @param plaintext: 32 bytes of data
        @param address: Logical address (32-byte aligned)
        @param nonce: 12-byte nonce
        @return: 32-byte ciphertext and 16-byte tag, as stored in flash
        """
        self._check_chunk(plaintext)
        output = self._aesccm.encrypt(self._ccm_nonce(nonce, address),
                                      self._reverse_blocks(plaintext), None)
        return (self._reverse_blocks(output[:CHUNK_SIZE]),
                output[CHUNK_SIZE:][::-1])

    def ccm_decrypt_chunk(self, ciphertext: bytes, tag: bytes, address: int,
                          nonce: bytes) -> bytes:
        """Decrypts one 32-byte chunk and checks its tag.
        @param ciphertext: 32 bytes of encrypted data
        @param tag: 16-byte tag read from flash
        @param address: Logical address (32-byte aligned)
        @param nonce: 12-byte nonce
        @return: Decrypted data
        """
        self._check_chunk(ciphertext)
        try:
            plaintext = self._aesccm.decrypt(
                self._ccm_nonce(nonce, address),
                self._reverse_blocks(ciphertext) + tag[::-1], None)
        except InvalidTag as e:
            raise ValueError(
                f'AES-CCM tag check failed at address {address:#x}') from e
        return self._reverse_blocks(plaintext)

    @staticmethod
    def _reverse_blocks(data: bytes) -> bytes:
        """Reverses the byte order of each 16-byte block (hardware
        order to AES order and back).
        """
        return b''.join(data[pos:pos + AES_BLOCK_SIZE][::-1]
                        for pos in range(0, len(data), AES_BLOCK_SIZE))

    @staticmethod
    def _ccm_nonce(nonce: bytes, address: int) -> bytes:
        """Builds the 13-byte CCM nonce from the nonce and the chunk
        address.
        """
        return Smif7Counter(nonce).block(address, 0)[1:1 + CCM_NONCE_SIZE]

    @staticmethod
    def _check_chunk(data: bytes):
        """Checks that the data is exactly one 32-byte chunk."""
        if len(data) != CHUNK_SIZE:
            raise ValueError(
                f'AES-CCM encrypts {CHUNK_SIZE}-byte chunks, '
                f'got {len(data)} bytes')
