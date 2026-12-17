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
"""Pure ML-DSA (RFC 9964) support for the COSE signing flow.

Adapter pattern: ``MLDSACOSEKey`` presents the project's ML-DSA key
handlers through the ``cwt`` ``COSEKeyInterface`` so that the ``cwt``
COSE_Sign encoder and the COSE decoder can use them unchanged.
"""
from typing import List, Optional, Union

from cwt.const import COSE_NAMED_ALGORITHMS_SUPPORTED
from cwt.cose_key_interface import COSEKeyInterface
from cwt.exceptions import DecodeError, VerifyError

from .dilithium.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from .key_handlers.ml_dsa_handler import MLDSAPrivateKey, MLDSAPublicKey

__all__ = ['COSE_ALGORITHM_NAMES', 'ML_DSA_COSE_ALGORITHMS', 'MLDSACOSEKey']

ML_DSA_COSE_ALGORITHMS = {'ML-DSA-44': -48, 'ML-DSA-65': -49,
                          'ML-DSA-87': -50}
# A new table: the ``cwt`` algorithm tables are never modified.
COSE_ALGORITHM_NAMES = {**COSE_NAMED_ALGORITHMS_SUPPORTED,
                        **ML_DSA_COSE_ALGORITHMS}

_AKP_KEY_TYPE = 7
_ML_DSA_NAMES = {ML_DSA_44: 'ML-DSA-44', ML_DSA_65: 'ML-DSA-65',
                 ML_DSA_87: 'ML-DSA-87'}
# Position of the protected header in the Sig_structure by context
_PROTECTED_INDEX = {'Signature1': 1, 'Signature': 2}
_ALG_LABEL = 1


class MLDSACOSEKey(COSEKeyInterface):
    """COSE key (kty AKP) backed by a pure ML-DSA key"""

    def __init__(self, key: Union[MLDSAPrivateKey, MLDSAPublicKey],
                 kid: Optional[bytes] = None) -> None:
        # pylint: disable=super-init-not-called
        # The base constructor rejects the AKP key type, therefore the
        # public properties are overridden instead.
        self._ml_dsa_key = key
        self._kid_value = kid
        self._name = _ML_DSA_NAMES[key.type]

    @property
    def kty(self) -> int:
        return _AKP_KEY_TYPE

    @property
    def kid(self) -> Optional[bytes]:
        return self._kid_value

    @property
    def alg(self) -> int:
        return ML_DSA_COSE_ALGORITHMS[self._name]

    @property
    def name(self) -> str:
        """The COSE algorithm name, e.g. ``ML-DSA-44``"""
        return self._name

    @property
    def key_ops(self) -> List[int]:
        return []

    @property
    def base_iv(self) -> None:
        return None

    @property
    def key(self) -> Union[MLDSAPrivateKey, MLDSAPublicKey]:
        return self._ml_dsa_key

    def to_dict(self):
        raise NotImplementedError(
            'COSE_Key export of ML-DSA keys is not supported')

    def sign(self, msg: bytes) -> bytes:
        """Signs the COSE Sig_structure using pure ML-DSA (empty ctx)"""
        if not isinstance(self._ml_dsa_key, MLDSAPrivateKey):
            raise ValueError('Public key cannot be used for signing')
        return self._ml_dsa_key.sign_pure(msg)

    def verify(self, msg: bytes, sig: bytes) -> None:
        """Verifies the signature of the COSE Sig_structure

        The algorithm in the signer's protected header must match the key.
        """
        if self._protected_alg(msg) != self.alg:
            raise VerifyError('The protected algorithm does not match '
                              f'the {self._name} key')
        if not isinstance(sig, bytes):
            raise VerifyError('The signature must be a byte string')
        public = self._ml_dsa_key
        if isinstance(public, MLDSAPrivateKey):
            public = public.public_key()
        if not public.verify_pure(msg, sig):
            raise VerifyError('Failed to verify the signature')

    def _protected_alg(self, msg: bytes) -> Optional[int]:
        """Gets the alg from the signer protected header in Sig_structure"""
        try:
            structure = self._loads(msg)
            index = _PROTECTED_INDEX.get(structure[0])
            protected = structure[index] if index else b''
            header = self._loads(protected) if protected else {}
        except (DecodeError, IndexError, TypeError) as err:
            raise VerifyError('Invalid Sig_structure') from err
        return header.get(_ALG_LABEL) if isinstance(header, dict) else None
