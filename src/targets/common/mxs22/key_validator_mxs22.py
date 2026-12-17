# (c) 2023-2026, Infineon Technologies AG, or an affiliate of Infineon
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
from ....core.key_validator import KeyValidator
from ....core.enums import KeyAlgorithm


class KeyValidatorMXS22(KeyValidator):
    """Key validator for MXS22 platform"""

    key_algorithms = (
        KeyAlgorithm.ECDSA_P256,
        KeyAlgorithm.ECDSA_P384,
        KeyAlgorithm.ECDSA_P521,
        KeyAlgorithm.AES128,
        KeyAlgorithm.AES256,
        KeyAlgorithm.ML_DSA_44,
        KeyAlgorithm.ML_DSA_65,
        KeyAlgorithm.ML_DSA_87
    )
