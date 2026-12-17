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
import logging
import re


logger = logging.getLogger(__name__)


def create_interpolation_map(variable):
    if not variable:
        return {}

    interpolation_map = {}
    for k, v in variable:
        if not re.fullmatch(r'\w+', k):
            raise SyntaxError(f"Invalid variable name '{k}'. "
                              f"Only alphanumeric and underscore "
                              f"are allowed")
        if k in interpolation_map:
            logger.warning('Overwriting variable: %s', k)
        interpolation_map[k] = v
    return interpolation_map


def interpolate_data(data, interpolation_map: dict):
    """Interpolates an object recursively"""
    if not interpolation_map:
        return data

    if isinstance(data, dict):
        return {
            k: interpolate_data(v, interpolation_map)
            for k, v in data.items()
        }
    elif isinstance(data, list):
        return [interpolate_data(itm, interpolation_map) for itm in data]
    elif isinstance(data, str):
        split_data = re.split(r'(\{\{ *\w+ *\}\})', data.strip())
        result_data = []
        for part in split_data:
            m = re.fullmatch(r'(\{\{ *(?P<cmd>\w+) *\}\})', part)
            if m:
                if m['cmd'] in interpolation_map:
                    result_data.append(interpolation_map[m['cmd']])
                else:
                    raise KeyError(f'Unknown variable: {m["cmd"]}')
            else:
                result_data.append(part)

        filtered = list(filter(lambda x: x != '', result_data))
        if len(filtered) == 1:
            return filtered[0]
        return ''.join(list(map(str, filtered)))
    else:
        return data
