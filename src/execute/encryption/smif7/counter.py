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
"""Counter blocks for AES-CCM XIP encryption.

Data is processed in 32-byte chunks. Each chunk is one CCM message of
two 16-byte AES blocks with its own 16-byte tag. The counter block for
AES block ``i`` (1 or 2; 0 for the tag) of the chunk at logical address
``A`` is::

    bits:  127..120 | 119..107  | 106..75 | 74..43 | 42..16  | 15..0
    field: flags    | IN2[12:0] | IN1     | IN0    | A[31:5] | i

IN0, IN1 and IN2 are the 12-byte nonce split into three little-endian
32-bit words.
"""
import struct

__all__ = [
    'AES_BLOCK_SIZE', 'CHUNK_SIZE', 'NONCE_SIZE', 'CTR_FLAGS',
    'Smif7Counter',
]

AES_BLOCK_SIZE = 16
CHUNK_SIZE = 32
NONCE_SIZE = 12
CTR_FLAGS = 0x01

_FLAGS_MASK = 0xFF
_IN2_MASK = 0x1FFF
_WORD_MASK = 0xFFFFFFFF
_ADDRESS_FIELD_MASK = 0x7FFFFFF
_INDEX_MASK = 0xFFFF

_FLAGS_SHIFT = 120
_IN2_SHIFT = 107
_IN1_SHIFT = 75
_IN0_SHIFT = 43
_ADDRESS_FIELD_SHIFT = 16
#: The address field holds A[31:5], the chunk index
_CHUNK_SHIFT = 5

_MAX_ADDRESS = 0xFFFFFFFF


class Smif7Counter:
    """Builds AES-CCM counter blocks for one nonce."""
    def __init__(self, nonce: bytes):
        """
        @param nonce: Nonce of at least 12 bytes. Extra bytes are
            ignored. Only the low 13 bits of IN2 are used
        """
        if len(nonce) < NONCE_SIZE:
            raise ValueError(
                f'AES-CCM nonce must be at least {NONCE_SIZE} bytes, '
                f'got {len(nonce)}')
        in0, in1, in2 = struct.unpack('<III', nonce[:NONCE_SIZE])
        self.in0 = in0
        self.in1 = in1
        self.in2 = in2 & _IN2_MASK

    def block(self, address: int, index: int,
              flags: int = CTR_FLAGS) -> bytes:
        """Builds a 16-byte counter block (AES input, big-endian).
        @param address: Logical address (32-byte aligned)
        @param index: AES block number in the chunk (0 for the tag)
        @param flags: CCM flags byte
        @return: Counter block
        """
        self._check_args(address, index)
        chunk_index = address >> _CHUNK_SHIFT
        flags_field = (flags & _FLAGS_MASK) << _FLAGS_SHIFT
        in2_field = (self.in2 & _IN2_MASK) << _IN2_SHIFT
        in1_field = (self.in1 & _WORD_MASK) << _IN1_SHIFT
        in0_field = (self.in0 & _WORD_MASK) << _IN0_SHIFT
        address_field = ((chunk_index & _ADDRESS_FIELD_MASK)
                         << _ADDRESS_FIELD_SHIFT)
        index_field = index & _INDEX_MASK
        value = (flags_field | in2_field | in1_field | in0_field
                 | address_field | index_field)
        return value.to_bytes(AES_BLOCK_SIZE, 'big')

    @staticmethod
    def _check_args(address: int, index: int):
        """Checks the chunk address and the block index."""
        if address % CHUNK_SIZE or not 0 <= address <= _MAX_ADDRESS:
            raise ValueError(
                f'Invalid AES-CCM chunk address {address:#x}: it must be '
                f'{CHUNK_SIZE}-byte aligned and fit in 32 bits')
        if not 0 <= index <= _INDEX_MASK:
            raise ValueError(
                f'Invalid AES-CCM block index {index}: it must be '
                f'0..{_INDEX_MASK}')
