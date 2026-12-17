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
import os

from ...policy_parser_primitives import PolicyParserPrimitives


class PolicyParserDeviceIdentityPSB3xxx(PolicyParserPrimitives):
    """Provides functionality for searching data in the policy file"""

    def __init__(self, json, policy_dir):
        """Provides access to the main policy parser class members"""
        self.json = json
        self.policy_dir = policy_dir
        PolicyParserPrimitives.__init__(self, self.json, self.policy_dir)

    def device_identity_images(self):
        """Gets a value of images property"""
        return self.images_field('images')

    def images_field(self, *keys):
        """Gets a field as a list of binaries"""
        images = self.field(*keys)
        if images:
            result = []
            for image in images:
                path = image
                if not os.path.isabs(path):
                    path = os.path.join(self.policy_dir, path)
                with open(path, 'rb') as f:
                    result.append(f.read())
            return result
        return None

    def device_identity_img_id(self):
        """Gets a value of img_id property"""
        return self.int_field('img_id')

    def device_identity_img_addr(self):
        """Gets a value of img_addr property"""
        return self.int_field('img_addr')

    def device_identity_img_info_offset(self):
        """Gets a value of img_info_offset property"""
        return self.int_field('img_info_offset')

    def device_identity_img_hash_addr(self):
        """Gets a value of img_hash_addr property"""
        return self.int_field('img_hash_addr')

    def device_identity_img_hash(self):
        """Gets a value of img_hash property"""
        return self.bin_file_or_hex_string_field('img_hash')

    def device_identity_l1_ver_img_idx(self):
        """Gets a value of l1_ver_img_idx property"""
        return self.int_field('l1_ver_img_idx')

    def device_identity_fill_img_hash(self):
        """Gets a value of fill_img_hash property"""
        return self.field('fill_img_hash')

    def int_field(self, *keys):
        """Gets a field as an integer"""
        value = self.field(*keys)
        if value:
            value = int(str(value), 0)
        else:
            value = None
        return value
