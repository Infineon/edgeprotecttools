# (c) 2019-2026, Infineon Technologies AG, or an affiliate of Infineon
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
import pkgutil
from importlib import import_module

from ..pkg_globals import PkgData


def __has_target_builder(package_path: str) -> bool:
    """Checks whether the package contains a 'target_builder' module"""
    return any(m.name == 'target_builder'
               for m in pkgutil.iter_modules([package_path]))


def __target_map() -> dict:
    """Creates a target map dynamically based on the presence of the
    target package.
    Each target is associated with a target builder. If the
    'target_builder' module is found in the package, the target module
    is imported, and its local target map is retrieved. The resulting map
    consolidates the parts from all available targets.
    The discovery relies on pkgutil instead of the file system so that
    it also works for modules bundled into a PyInstaller archive
    """
    full_target_map = {}
    pkg_name = PkgData.package_root()
    for entry in pkgutil.iter_modules(__path__):
        if not entry.ispkg:
            continue
        if __has_target_builder(os.path.join(__path__[0], entry.name)):
            module = import_module(f'.targets.{entry.name}', package=pkg_name)
            target_map = module.target_map
            for k, v in target_map.items():
                if k in full_target_map:
                    full_target_map[k].update(v)
                else:
                    full_target_map.update({k: v})
    return full_target_map


def target_data(target_name, rev=None):
    """Gets target data from the map"""
    target_name = target_name.lower()
    target_map = __target_map()
    if 'class' in target_map[target_name]:
        return target_map[target_name]
    if rev:
        rev = rev.lower()
        if rev in target_map[target_name]:
            return target_map[target_name][rev]
        raise ValueError(
            f"Target '{target_name}' does not have revision '{rev}'")
    if 'default' in target_map[target_name]:
        return target_map[target_name]['default']
    return next(iter(target_map[target_name].items()))[1]


def default_rev(target_name):
    """Gets the default revision name for a target.
    Returns None if the target has no revisions.
    """
    target_name = target_name.lower()
    revisions = __target_map()[target_name]
    if 'class' in revisions:
        return None
    default_entry = revisions.get('default')
    if default_entry is None:
        return None
    for rev, entry in revisions.items():
        if rev != 'default' and entry == default_entry:
            return rev
    return None


def print_targets():
    """Prints target list"""
    output = {}
    for target_name in __target_map():
        target = target_data(target_name)
        tmp = output.get(target['family'], [])
        tmp.append(target_name)
        output[target['family']] = tmp
    print('Supported targets and families:')
    for family, targets in output.items():
        print(f'{family}:')
        for target_name in targets:
            print(f'\t{target_name}')


def get_target_builder(director, target_name, rev=None):
    """Gets target builder by target name"""
    try:
        target = target_data(target_name, rev=rev)
        director.builder = target['class'](target_name, rev=rev)
        return director.builder
    except KeyError as e:
        raise ValueError(f'Unknown target "{target_name}"') from e


def print_targets_extended():
    """Prints extended target list"""
    print('target|type|display_name|family')
    for k in __target_map():
        data = target_data(k)
        print(f'{k}|{data["type"]}|{data["display_name"]}|{data["family"]}')


def is_mxs40v1(target):
    """Gets a value indicating whether the target belongs
    to MXS40v1 platform"""
    return target_data(target)['platform'] == 'psoc64'


def is_mxs40sv2(target):
    """Gets a value indicating whether the target belongs
    to MXS40Sv2 platform"""
    return target_data(target)['platform'] == 'mxs40sv2'


def is_cywxx829(target):
    """Gets a value indicating whether the target belongs
    to the CYW20829 or CYW89829 family
    """
    return target.lower() in ('cyw20829', 'cyw89829')


def is_mxs22(target):
    """Gets a value indicating whether the target belongs
    to MXS22 platform"""
    return target_data(target)['platform'] == 'mxs22'


def is_traveo_t2g(target):
    """Gets a value indicating whether the target belongs
    to Traveo T2G platform"""
    return target_data(target)['platform'] == 'traveo_t2g'


def is_cyw559xx(target):
    """Gets a value indicating whether the target belongs
    to cyw559xx platform"""
    return target_data(target)['platform'] == 'cyw559xx'

def is_psb3xxx(target):
    """Gets a value indicating whether the target is PSB3xxx"""
    return target.lower() in ('psb3xxx', 'psb3x1x', 'psb3x2x')

def is_helium(target):
    """Gets a value indicating whether the target belongs
    to Helium platform"""
    return target_data(target)['platform'] == 'helium'
