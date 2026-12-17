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
from contextlib import contextmanager

from .api_mxs22 import Mxs22API


class Psb3xxxAPI(Mxs22API):
    """Extend MXS22 provisioning with PSB3XXX DRUM programming."""

    def create_provisioning_packet(self, drum_addr=None, **kwargs):
        """Create a packet with an optional DRUM image start address."""
        with self._drum_policy(drum_addr):
            return super().create_provisioning_packet(**kwargs)

    def build_ramapp_package(self, app, output, key=None, hex_addr=None,
                             slot_size=None, drum_addr=None, **kwargs):
        """Build a RAM application package.

        Use the OEM flow when a DRUM address is supplied. The package
        builder uses flow_name to select the correct RAM application.
        """
        if drum_addr is not None:
            kwargs['flow_name'] = 'prov_oem'
        return super().build_ramapp_package(
            app, output, key=key, hex_addr=hex_addr, slot_size=slot_size,
            **kwargs)

    def provision_device(self, probe_id=None, ap='sysap', drum_addr=None,
                         **kwargs):
        """Run device provisioning.

        Use the OEM flow when a DRUM address is supplied. The provisioning
        process uses flow_name to select the flow to execute.
        """
        if drum_addr is not None:
            kwargs['flow_name'] = 'prov_oem'
        return super().provision_device(probe_id=probe_id, ap=ap, **kwargs)

    def re_provision_device(self, probe_id=None, ap='sysap', drum_addr=None,
                            **kwargs):
        """Run device reprovisioning.

        Use the OEM flow when a DRUM address is supplied. The reprovisioning
        process uses flow_name to select the flow to execute.
        """
        if drum_addr is not None:
            kwargs['flow_name'] = 'prov_oem'
        return super().re_provision_device(probe_id=probe_id, ap=ap, **kwargs)

    @contextmanager
    def _drum_policy(self, drum_addr):
        """Set the DRUM address in memory for the current operation."""
        if drum_addr is None:
            yield
            return

        parser = self.target.policy_parser
        policy = parser.json or {
            'policy': {
                'platform': 'psb3xxx', 'version': 1.0, 'type': 'prov_oem'
            }
        }
        override = {
            **policy,
            'drum_address': {
                **policy.get('drum_address', {}), 'value': drum_addr
            }
        }
        previous_state = self._policy, self.target.policy, parser.json
        self._policy = None
        self.target.policy = None
        parser.json = override
        try:
            yield
        finally:
            self._policy, self.target.policy, parser.json = previous_state
