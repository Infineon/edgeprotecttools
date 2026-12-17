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


def device_identity_asset_map(parser):
    """Gets protected and unprotected parts of the device_identity packet
    @param parser: Policy parser object
    @return: Unprotected data, protected data, list of IDs that have to
    be represented as a CBOR blob
    """
    unprotected = {
        'images': {
            'value': parser.device_identity_images()
        }
    }
    protected = {
        'img_id': {
            'id': 'img_id',
            'value': parser.device_identity_img_id()
        },
        'img_addr': {
            'id': 'img_addr',
            'value': parser.device_identity_img_addr()
        },
        'img_info_offset': {
            'id': 'img_info_offset',
            'value': parser.device_identity_img_info_offset()
        },
        'img_hash_addr': {
            'id': 'img_hash_addr',
            'value': parser.device_identity_img_hash_addr()
        },
        'img_hash': {
            'id': 'img_hash',
            'value': parser.device_identity_img_hash()
        },
        'l1_ver_img_idx': {
            'id': 'l1_ver_img_idx',
            'value': parser.device_identity_l1_ver_img_idx()
        },
        'fill_img_hash': {
            'id': 'fill_img_hash',
            'value': parser.device_identity_fill_img_hash()
        }
    }
    cbor_blobs = []

    return unprotected, protected, cbor_blobs
