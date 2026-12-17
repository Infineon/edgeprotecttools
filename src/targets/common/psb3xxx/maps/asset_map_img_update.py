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
EXT_PARAM = 0x15020000


def img_update_asset_map(parser, **_):
    """Gets protected and unprotected parts of the image update
    provisioning packet
    @param parser: Policy parser object
    @return: Unprotected data, protected data, list of IDs that have to
    be represented as a CBOR blob
    """

    unprotected = {
        'cpuss_image.value': {
            'id': 0x15010001,
            'value': _read_cert(parser.cpuss_image())
        }
    }
    protected = {
        'external_parameters.wifiss_addr.value': {
            'id': 0x15020001,
            'value': parser.wifiss_addr(),
            'parent': EXT_PARAM
        },
        'external_parameters.wifiss_size.value': {
            'id': 0x15020002,
            'value': parser.wifiss_size(),
            'parent': EXT_PARAM
        },
        'wifiss_image.value': {
            'id': 0x15010001,
            'value': _read_cert(parser.wifiss_image())
        }
    }
    cbor_blobs = []

    return unprotected, protected, cbor_blobs


def _read_cert(cert):
    if cert:
        with open(cert, 'rb') as fp:
            return fp.read()
    return None
