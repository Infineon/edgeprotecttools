"""
Copyright 2026 Cypress Semiconductor Corporation (an Infineon company)
or an affiliate of Cypress Semiconductor Corporation. All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
"""
import hashlib
import os

from enum import Enum

from .general import KeyClass

from ....core.dilithium.ml_dsa import (
    ML_DSA_44, ML_DSA_65, ML_DSA_87,
    HASH_ML_DSA_44, HASH_ML_DSA_65, HASH_ML_DSA_87
)


class MLDSAUsageError(Exception):
    """Custom exception for MLDSA usage errors."""


class MLDSAMode(Enum):
    HASH_ML_DSA = "hash-ml-dsa"
    PURE_ML_DSA = "pure-ml-dsa"


class MLDSAPublic(KeyClass):
    """
    Represents a public ML-DSA key.
    """

    sig_tlv_map = {
        ML_DSA_44: "ML_DSA_44_SIG",
        ML_DSA_65: "ML_DSA_65_SIG",
        ML_DSA_87: "ML_DSA_87_SIG",
        HASH_ML_DSA_44: "HASH_ML_DSA_44_SIG",
        HASH_ML_DSA_65: "HASH_ML_DSA_65_SIG",
        HASH_ML_DSA_87: "HASH_ML_DSA_87_SIG",
    }

    supported_hashes = ('sha256', 'sha384', 'sha512')

    def __init__(self, key):
        """
        Initialize an ML-DSA public instance.
        Args: key: The public ML-DSA key object.
        """
        self.key = key
        self.mode = None
        self.hash_name = None

    def apply_settings(self, **kwargs):
        mode = kwargs.get('ml_dsa_mode')
        if mode:
            try:
                self.mode = MLDSAMode(mode)
            except ValueError:
                raise MLDSAUsageError(f"Unsupported ML-DSA mode: {mode}")

        hash_name = kwargs.get('user_sha', '').lower()
        if hash_name:
            if hash_name not in self.supported_hashes:
                raise MLDSAUsageError(f"Unsupported hash name: {hash_name}")
            self.hash_name = hash_name

    @property
    def signature_type(self):
        if self.mode == MLDSAMode.HASH_ML_DSA:
            if self.key.type == ML_DSA_44:
                return HASH_ML_DSA_44
            elif self.key.type == ML_DSA_65:
                return HASH_ML_DSA_65
            elif self.key.type == ML_DSA_87:
                return HASH_ML_DSA_87
            raise MLDSAUsageError(f'Invalid key type: {self.key.key_type}')
        elif self.mode == MLDSAMode.PURE_ML_DSA:
            if self.key.type == ML_DSA_44:
                return ML_DSA_44
            elif self.key.type == ML_DSA_65:
                return ML_DSA_65
            elif self.key.type == ML_DSA_87:
                return ML_DSA_87
            raise MLDSAUsageError(f'Invalid key type: {self.key.key_type}')
        raise MLDSAUsageError(f'Invalid ML-DSA mode: {self.mode}')

    def verify(self, data, signature):
        if self.mode == MLDSAMode.PURE_ML_DSA:
            return self.signature_type.verify(
                self.key.key, self._digest(data), signature
            )
        elif self.mode == MLDSAMode.HASH_ML_DSA:
            return self.signature_type.verify_with_pre_hash(
                self.key.key, data, signature, self.hash_name, ctx=b""
            )
        else:
            raise MLDSAUsageError(f'Invalid ML-DSA mode: {self.mode}')

    def _digest(self, data):
        if self.hash_name in self.supported_hashes:
            return getattr(hashlib, self.hash_name)(data).digest()
        else:
            raise MLDSAUsageError(
                f"Unsupported hash name: {self.hash_name}"
            )

    def _get_public(self):
        return self.key

    def get_public_bytes(self):
        """
        Get the public key bytes.
        Returns:
            bytes: The public ML-DSA key.
        """
        return self._get_public().key

    def sig_tlv(self):
        """
        Get the signature TLV (Type-Length-Value) identifier.
        Returns:
            str: The signature TLV identifier for ML-DSA.
        """
        return self.sig_tlv_map[self.signature_type]

    def sig_type(self):
        if self.key.type == ML_DSA_44:
            return ML_DSA_44
        elif self.key.type == ML_DSA_65:
            return ML_DSA_65
        elif self.key.type == ML_DSA_87:
            return ML_DSA_87
        else:
            raise MLDSAUsageError(f'Invalid key type: {self.key.key_type}')


class MLDSAPrivate(MLDSAPublic):
    """
    Represents a private ML-DSA key.
    """

    def _get_public(self):
        return self.key.public_key()

    def sign(self, payload):
        """
        Sign the given payload using the ML-DSA private key.
        Args:
            payload (bytes): The data to be signed.
        Returns:
            bytes: The signature.
        """
        if self.mode not in (MLDSAMode.HASH_ML_DSA, MLDSAMode.PURE_ML_DSA):
            raise MLDSAUsageError(f"Unsupported signing mode: {self.mode}")
        if not self.hash_name:
            raise MLDSAUsageError("Hash name must be specified for"
                                  " signing with ML-DSA private key")
        if self.mode == MLDSAMode.HASH_ML_DSA:
            return self.signature_type.sign_with_pre_hash(
                self.key.key, payload, self.hash_name,
                ctx=b'', deterministic=False
            )
        return self.signature_type.sign(
            self.key.key, self._digest(payload),
            ctx=b'', deterministic=False, rnd=None
        )
