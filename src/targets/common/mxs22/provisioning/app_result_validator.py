# (c) 2024-2026, Infineon Technologies AG, or an affiliate of Infineon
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

from cbor import cbor
from cwt import COSE, COSEKey, VerifyError

from .....core.key_handlers.ec_handler import ECHandler
from .....targets.common.mxs22.enums import DeviceResponse, CoseSign1Packet

logger = logging.getLogger(__name__)


class AppResultsValidator:
    """Validates RAM app out results"""
    def __init__(self, results_path):
        self.results = results_path
        self.results_data = self.load_data(self.results)

    def validate(self):
        """Validates out results response packet signature if signed
         and returns RAM app status code
         """
        response = self.results_data
        cose_packet = response.get(CoseSign1Packet.COSE_PACKET_ID)
        if cose_packet is None:
            logger.info('RAM app response is unsigned')
            return self._app_status(response)

        try:
            cbor_data = cbor.loads(cose_packet)
            assets = cbor.loads(cbor_data.value[2])
        except Exception as exc:
            raise ValueError('Unexpected format of response data') from exc
        raw_key = assets.get(DeviceResponse.ALIAS_PUB_KEY)
        if not raw_key:
            raw_key = assets.get(DeviceResponse.DICE_DEV_ID_PUB_KEY)
        status = self._app_status(assets)
        try:
            signature = cbor_data.value[3]
        except Exception as exc:
            raise ValueError('Unexpected format of response data') from exc
        if signature:
            if not raw_key:
                raise ValueError('Signing public key is missing from response data')
            dice_key = ECHandler.populate_public_key(raw_key, curve='auto')
            json_key = ECHandler.public_jwk(dice_key, None)
            cose_key = COSEKey.from_jwk(json_key)
            ctx = COSE.new()
            try:
                verified_payload = ctx.decode(cose_packet, cose_key)
                logger.info('RAM app results verification success')
            except VerifyError:
                logger.error('RAM app results verification failed')
                return status
            try:
                verified_response = cbor.loads(verified_payload)
            except Exception as exc:
                raise ValueError(
                    'Unexpected format of response data') from exc
            return self._app_status(verified_response)
        logger.info('RAM app response is unsigned')
        return status

    @staticmethod
    def load_data(results_path):
        """Loads device response data"""
        with open(results_path, 'rb') as f:
            data = f.read()
        size_bytes = data[:4]
        content = data[4:]
        expected_size = int.from_bytes(size_bytes, byteorder='little')
        if len(size_bytes) == 4 and expected_size == len(content):
            data = content
            logger.debug(
                'Size header indicates %d bytes of response data',
                expected_size)
        try:
            app_data = cbor.loads(data)
        except Exception as exc:
            raise ValueError('Unexpected app response format') from exc
        if not isinstance(app_data, dict):
            raise ValueError('Unexpected app response format')
        response = app_data.get(DeviceResponse.DEV_RSP, app_data)
        if not isinstance(response, dict):
            raise ValueError('Unexpected app response format')
        return response

    @staticmethod
    def _app_status(response):
        """Return the app status from a decoded response map"""
        status = response.get(DeviceResponse.APP_STATUS)
        if status is None:
            raise ValueError('App status is missing from response data')
        return int.from_bytes(status, 'little')

    @staticmethod
    def print_ram_app_status(code, status_codes):
        """
        Outputs RAM app status and description
        @param code: RAM app execution status code
        @param status_codes: RAM applications status codes
        return: ProvisioningStatus.OK if status CYAPP_SUCCESS
                else ProvisioningStatus.FAIL
        """
        status, desc = status_codes.status_by_code(code)
        msg = f'Application execution completed with status code: ' \
              f'({code:#010x}) - {status}: {desc}'
        if status == 'CYAPP_SUCCESS':
            logger.info(msg)
        else:
            logger.error(msg)
