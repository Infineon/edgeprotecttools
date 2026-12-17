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
import os

import cwt
from cbor import cbor
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cwt.cose_key_interface import COSEKeyInterface
from cwt.utils import to_cose_header

from .bitops import number_size
from .cose_ml_dsa import COSE_ALGORITHM_NAMES, MLDSACOSEKey
from .key_handlers import load_private_key, load_public_key
from .key_handlers.ec_handler import ECHandler
from .key_handlers.rsa_handler import RSAHandler
from .key_handlers.ml_dsa_handler import MLDSAPrivateKey, MLDSAPublicKey


class Cose:
    """CBOR object encryption and signing"""

    @staticmethod
    def cose_sign1(payload, key_path, kid=None):
        """Converts to COSE Single Signer Data
        @param payload: Data for signing
        @param key_path: Key path to signing
        @param kid: Key ID
        @return: Encoded and signed COSE single signer data
        """
        Cose._validate_kid(kid)

        key = Cose._cose_key(key_path, kid=kid)
        protected = {1: key.alg}
        unprotected = {'kid': key.kid} if kid is not None else {}
        encoded = Cose._sign(
            payload=payload,
            key=key,
            kid=kid,
            protected=protected,
            unprotected=unprotected
        )
        return encoded

    @staticmethod
    def cose_sign(payload, keys, kids=None):
        """Converts binary data to COSE Signed Data Object
        @param payload: Data to be signed
        @param keys: Signing keys paths
        @param kids: Key IDs
        @return: Encoded and signed COSE signed data object
        """
        signers = []
        if not kids:
            kids = (None, None)
        for key, kid in zip(keys, kids):
            Cose._validate_kid(kid)
            kid = str(kid) if kid else None
            sign_key = Cose._cose_key(key, kid=kid)
            protected = {1: sign_key.alg}
            unprotected = {'kid': sign_key.kid} if kid is not None else {}
            signers.append(cwt.Signer.new(
                sign_key,
                protected=protected,
                unprotected=unprotected
            ))
        encoded = Cose._sign(payload=payload, signers=signers)
        return encoded

    @staticmethod
    def add_signature1(payload, signature, algorithm, kid=None):
        """Adds signature to CBOR and serializes
        @param payload: Data to be signed
        @param signature: Signature bytes.
        @param kid: Key ID
        @param algorithm: Signature algorithm
        @return: COSE Single Signer Data Object
        """
        Cose._validate_kid(kid)

        unprotected = Cose._prepare_kid(kid)
        protected = Cose._prepare_alg(algorithm)
        payload = cbor.loads(payload)
        res = cbor.Tag(18, [protected, unprotected, payload[3], signature])
        data = cbor.dumps(res)
        return data

    @staticmethod
    def add_signature(payload, signature, algorithm, kid=None):
        """Adds signature to CBOR and serializes
        @param payload: Data to be signed
        @param signature: A tuple of multiple signatures
        @param kid: A tuple of key IDs
        @param algorithm: A tuple of signature algorithms
        @return: COSE Signed Data Object
        """
        signers = []
        b_protected = b""
        if not kid:
            kids = (None, None)
        else:
            kids = kid
        for sig, alg, kid in zip(signature, algorithm, kids):
            Cose._validate_kid(kid)
            unprotected = Cose._prepare_kid(kid)
            protected = Cose._prepare_alg(alg)
            signers.append([protected, unprotected, sig])
        payload = cbor.loads(payload)
        res = cbor.Tag(98, [b_protected, {}, payload[4], signers])
        data = cbor.dumps(res)
        return data

    @staticmethod
    def prepare_hsm_sign1(payload, algorithm):
        """Prepares COSE_Sign1 data for HSM signature"""
        alg = Cose._prepare_alg(algorithm)
        sig_structure = ['Signature1', alg, b'', payload]
        return cbor.dumps(sig_structure)

    @staticmethod
    def prepare_hsm_sign(payload, algorithms):
        """Prepares COSE_Sign data for HSM signature"""
        structs_to_sign = []
        for alg in algorithms:
            alg = Cose._prepare_alg(alg)
            sig_structure = ['Signature', b'', alg, b'', payload]
            structs_to_sign.append(cbor.dumps(sig_structure))
        return structs_to_sign

    @staticmethod
    def verify(data, key_path, kid=None):
        """Verifies COSE_Sign1 signature
        @param data: COSE_Sign1 data
        @param key_path: Verification key path
        @param kid: Key ID
        @return: True if verified, otherwise False
        """
        key = Cose._cose_key(key_path, kid=kid)
        try:
            Cose._verify(data=data, keys=key)
        except cwt.exceptions.VerifyError:
            return False
        return True

    @staticmethod
    def _validate_kid(kid):
        """Raises TypeError if the key ID type is not supported"""
        if not isinstance(kid, (int, str, type(None))):
            raise TypeError(
                f"'kid' is of type '{type(kid).__name__}', "
                f"'int', 'str' is expected")

    @staticmethod
    def _cose_key(key_path, kid=None) -> COSEKeyInterface:
        """Gets a COSE key based on JWK, PEM, or DER"""
        kid_encoded = Cose._cose_kid(kid)
        try:
            key = load_private_key(key_path)
        except ValueError:
            key = load_public_key(key_path)
        h = None
        if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
            h = RSAHandler
        elif isinstance(
                key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
            h = ECHandler
        elif isinstance(key, (MLDSAPrivateKey, MLDSAPublicKey)):
            return MLDSACOSEKey(key, kid=kid_encoded)
        else:
            raise ValueError(f"Unsupported key type {type(key)}")
        alg = h.alg(key)
        k = h.private_pem(key) if h.is_private_key(key) else h.public_pem(key)
        return cwt.COSEKey.from_pem(k, kid=kid_encoded, alg=alg)

    @staticmethod
    def _cose_kid(kid=None):
        if kid:
            if isinstance(kid, str):
                if kid.startswith('0x'):
                    kid_raw = int(kid, 16)
                    kid_encoded = kid_raw.to_bytes(number_size(kid_raw),
                                                   byteorder='little')
                else:
                    kid_encoded = kid.encode('utf-8')
            elif isinstance(kid, int):
                kid_encoded = kid.to_bytes(number_size(kid), byteorder='little')
            elif isinstance(kid, bytes):
                kid_encoded = kid
            else:
                raise ValueError(f"Unsupported 'kid' type {type(kid)}")
        else:
            kid_encoded = None
        return kid_encoded

    @staticmethod
    def _prepare_alg(algorithm):
        """Prepares COSE algorithm for HSM signature"""
        return cbor.dumps(to_cose_header(
            {'alg': algorithm.upper()}, algs=COSE_ALGORITHM_NAMES)
        )

    @staticmethod
    def _prepare_kid(kid):
        """Prepares COSE key ID for HSM signature"""
        kid_encoded = Cose._cose_kid(kid)
        return {4: kid_encoded} if kid is not None else {}

    @staticmethod
    def _sign1_fallback(**kwargs) -> bytes:
        key = kwargs['key']
        kid = kwargs.get('kid')
        payload = kwargs['payload']
        tbs = Cose.prepare_hsm_sign1(payload, key.name)
        return Cose.add_signature1(tbs, key.sign(tbs), key.name, kid)

    @staticmethod
    def _sign(**kwargs) -> bytes:
        key = kwargs.get('key')
        if isinstance(key, MLDSACOSEKey):
            return Cose._sign1_fallback(**kwargs)
        kwargs.pop('kid', None)
        ctx = cwt.COSE.new()
        return ctx.encode_and_sign(**kwargs)

    @staticmethod
    def _verify(**kwargs) -> bytes:
        ctx = cwt.COSE.new()
        return ctx.decode(**kwargs)

    @staticmethod
    def dump(payload, output):
        """Dump data to a file
        @payload: CBOR data to save
        @output: Path to save file
        """
        dir_name = os.path.dirname(output)
        if dir_name:
            os.makedirs(dir_name, exist_ok=True)
        output = os.path.abspath(output)
        with open(output, 'wb') as fp:
            fp.write(payload)
