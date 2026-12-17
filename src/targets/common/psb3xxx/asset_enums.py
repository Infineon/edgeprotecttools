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
from enum import Enum


ListenWindow = Enum(
    value='Time',
    names=[
        ('0 ms', 0),
        ('1 ms', 1),
        ('20 ms', 20),
        ('100 ms', 100),
        ('None', 0),
    ]
)

SecureBoot = Enum(
    value='Mode',
    names=[
        ('Disabled', 0x9ADC8D08),
        ('HashLock', 0xFE2D5368),
        ('Signature', 0x71EC07DB)
    ]
)

BlockedPC = Enum(
    value='PCx',
    names=[
        ('PC1', 0x000000F0),
        ('PC2', 0x00000F00),
        ('PC3', 0x0000F000),
        ('PC4', 0x000F0000),
        ('PC5', 0x00F00000),
        ('PC6', 0x0F000000),
        ('PC7', 0xF0000000)
    ]
)

WarmBoot = Enum(
    value='Warm_Boot',
    names=[
        ('Disabled', 0x8E13F824),
        ('FastL2Boot', 0xEAE22644),
        ('InstantL2Boot', 0x74378505),
        ('InstantBoot', 0x16FF363E)
    ]
)

IfxKeyRevocation = {
    'IFX_ROT_KEY': 0x01,
    'IFX_RTS_INTEGRITY_KEY': 0x02,
    'IFX_RTS_ENCRYPTION_KEY': 0x04,
    'IFX_RMA_MASTER_KEY': 0x08,
    'IFX_SUBSYS1_INTEGRITY_KEY': 0x40,
    'IFX_SUBSYS1_ENCRYPTION_KEY': 0x80,
    'IFX_SUBSYS2_INTEGRITY_KEY': 0x100,
    'IFX_SUBSYS2_ENCRYPTION_KEY': 0x200
}

DFU = Enum(
    value='DFU',
    names=[
        ('Disabled', 0x88A5A500),
        ('Enabled', 0x445A5AF1)
    ]
)

OTP_TYPE = Enum(
    value='OTP_TYPE',
    names=[
        ('UNKNOWN', 0),
        ('ATOMIC2', 1)
    ]
)
