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
import os

from ..mxs22 import ProjectInitializerMXS22

logger = logging.getLogger(__name__)


class ProjectInitializerPSB3xxx(ProjectInitializerMXS22):
    """
    A class that implements project creation logic for PSB3xxx target
    """
    def __init__(self, target):
        super().__init__(target=target)
        self.fw_update_images_dirname = 'fw_update_images'
        self.fw_update_images_src = os.path.join(self.target_dir,
                                                 self.fw_update_images_dirname)

    @property
    def existing_files(self):
        """Return project files that would be overwritten during setup"""
        return super().existing_files + self.existing_fw_update_images()

    def existing_fw_update_images(self):
        """Gets existing firmware update images in the project directory"""
        src = self.fw_update_images_src
        dest = os.path.join(self.cwd, self.fw_update_images_dirname)
        files = self._get_dir_filenames(src)
        return [
            os.path.join(dest, file_name)
            for file_name in files
            if os.path.isfile(os.path.join(dest, file_name))
        ]

    def copy_project_files(self):
        """Copy all PSB3xxx project files to the user project directory"""
        super().copy_project_files()
        self.copy_fw_update_images()

    def copy_fw_update_images(self):
        """Copy firmware update images to the user project directory"""
        src = self.fw_update_images_src
        dest = os.path.join(self.cwd, self.fw_update_images_dirname)
        files = self._get_dir_filenames(src)
        self.copy_files(src, dest, files)

    @property
    def misc_files(self):
        """
        Gets miscellaneous project files
        Must follow the project folder structure for PSB3xxx target
        """
        return {
            self.keys_dirname: [
                'ec_key_tmpl.json',
                'rsa_key_tmpl.json'
            ],
            self.packets_dirname: [
                'debug_token.json',
                'debug_token_ifx.json',
                'rma_token.json',
                'open_rma_token.json',
                'ifx_key_revoke_token.json',
                'integrity_exam_custom_regions.json',
                'template_device_cert.json',
                'template_manufacturing_cert.json',
                'template_oem_cert.json',
                'template_oem_csr.json',
                'img_prog_meta.json'
            ]
        }

    @staticmethod
    def _get_dir_filenames(src: str) -> list[str]:
        """Return file paths relative to a directory, recursively"""
        files = [
            os.path.relpath(os.path.join(root, file_name), src)
            for root, _, file_names in os.walk(src)
            for file_name in file_names
        ]
        return files
