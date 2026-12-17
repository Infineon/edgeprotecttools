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

from .asset_map_ifx_provisioning import ifx_provisioning_asset_map
from .asset_map_oem_provisioning import oem_provisioning_asset_map
from .asset_map_device_identity import device_identity_asset_map
from .asset_map_img_update import img_update_asset_map
from ...mxs22.enums import DeviceIntegrity
from ...mxs22.maps import AssetMapMXS22, device_integrity_asset_map

logger = logging.getLogger(__name__)

IFX_PROVISIONING_CBOR_MAP_ID = 0x10000000
OEM_PROVISIONING_CBOR_MAP_ID = 0x11000000
IMG_UPDATE_CBOR_MAP_ID = 0x15000000
IMG_UPDATE_EXT_PARAM_CBOR_MAP_ID = 0x15020000
IMG_UPDATE_OEM_IMAGE_CBOR_MAP_ID = 0x15030000


class AssetMapPSB3xxx(AssetMapMXS22):
    """Asset map for PSoC PSB3xxx target"""

    @staticmethod
    def get(parser, **kwargs):
        """Gets protected and unprotected parts of the CBOR packet.
        The items represent policy fields as a key-value pairs where
        the key is a field ID
        @param parser: Policy parser object
        @return: CBOR map ID, unprotected data, protected data
        """
        policy_type = kwargs.get('flow_name')
        if not policy_type:
            policy_type = parser.policy_type()
        if policy_type in (
                'prov_icv_provisioned', 'prov_icv_normal_provisioned',
                'device_identity', 'prov_icv_sort'
        ):
            cbor_map_id = IFX_PROVISIONING_CBOR_MAP_ID
            unprotected, protected, cbor_blobs = ifx_provisioning_asset_map(
                parser)
        elif policy_type in ('device_identity_item', 'device_identity_images'):
            cbor_map_id = IFX_PROVISIONING_CBOR_MAP_ID
            unprotected, protected, cbor_blobs = device_identity_asset_map(
                parser)
        elif policy_type == 'prov_oem':
            cbor_map_id = OEM_PROVISIONING_CBOR_MAP_ID
            unprotected, protected, cbor_blobs = oem_provisioning_asset_map(
                parser, **kwargs)
        elif policy_type == 'device_integrity_exam':
            cert_path = kwargs.get('integrity_cert')
            cert_data = AssetMapPSB3xxx._integrity_cert_data(cert_path)
            cbor_map_id = DeviceIntegrity.ENTR_EXAM_CMD
            unprotected, protected, cbor_blobs = device_integrity_asset_map(
                ifx_integrity_cert=cert_data, **kwargs)
        elif policy_type == 'img_update_wifiss_params':
            cbor_map_id = IMG_UPDATE_CBOR_MAP_ID
            unprotected, protected, cbor_blobs = img_update_asset_map(
                parser, **kwargs
            )
        elif policy_type == 'img_update_wifiss':
            cbor_map_id = IMG_UPDATE_OEM_IMAGE_CBOR_MAP_ID
            unprotected, protected, cbor_blobs = img_update_asset_map(
                parser, **kwargs
            )
        elif policy_type == 'img_update_cpuss':
            cbor_map_id = IMG_UPDATE_CBOR_MAP_ID
            unprotected, protected, cbor_blobs = img_update_asset_map(
                parser, **kwargs
            )
        else:
            raise ValueError(f"Invalid policy type '{policy_type}'")

        return cbor_map_id, unprotected, protected, cbor_blobs

