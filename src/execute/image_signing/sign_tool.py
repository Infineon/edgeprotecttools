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
import logging
import tempfile
import hashlib
from typing import Union

from cryptography.hazmat.primitives.asymmetric import ec
from pyhsslms import LmsPrivateKey

from ...core.key_handlers import load_enckey
from ..encryption import XIP_ROLES, xip_encryptor_class, xip_role
from ...core.signtool_base import SignToolBase
from ...core.key_handlers.ec_handler import ECHandler
from ...core.xmss.xmss import XMSSPrivateKey
from ...execute.imgtool.image import TLV_VALUES, TLV_INFO_SIZE
from ...execute.image_signing.image import Image, TLV
from ...execute.image_signing.image_config_parser import ImageConfigParser
from ...pkg_globals import PkgData

logger = logging.getLogger(__name__)

#: AES-CCM encrypted regions must start on a 256-byte boundary
_AES_CCM_REGION_ALIGNMENT = 0x100


class SignTool(SignToolBase):
    """Image signing and manipulations with its data"""

    DEFAULT_HEADER_SIZE = 0x400
    DEFAULT_SLOT_SIZE = 0x20000
    DEFAULT_MIN_ERASE_SIZE = 0x8000
    DEFAULT_MAX_SECTORS = 128

    def __init__(self):
        self.output = None
        self.key_path = None
        self.key = None
        self.user_sha = 'auto'
        self.erased_val = 0
        self.header_size = self.DEFAULT_HEADER_SIZE
        self.slot_size = self.DEFAULT_SLOT_SIZE
        self.image_version = '0.0.0'
        self.security_counter = None
        self.align = 8
        self.max_align = None
        self.public_key_format = None
        self.pubkey_encoding = None
        self.signature_encoding = None
        self.pad = False
        self.confirm = False
        self.test = False
        self.overwrite_only = False
        self.boot_record = None
        self.min_erase_size = self.DEFAULT_MIN_ERASE_SIZE
        self.hex_addr = None
        self.load_addr = None
        self.rom_fixed = None
        self.max_sectors = self.DEFAULT_MAX_SECTORS
        self.save_enctlv = False
        self.dependencies = None
        self.encrypt = None
        self.decrypted = None
        self.endian = 'little'
        self.tlv = []
        self.prot_tlv = []
        self.remove_tlv = []
        self.enckey = None
        self.enckey_role = 'xip'
        self.encrypt_addr = None
        self.nonce = None
        self.nonce_output = None
        self.kdf = None
        self.random_iv = True
        self.ml_dsa_mode = 'pure-ml-dsa'

    def initialize(self, kwargs):
        """Initializes class attributes with the keyword arguments"""
        if kwargs.get('output'):
            self.output = os.path.abspath(kwargs.get('output'))

        if kwargs.get('key_path'):
            self.key_path = os.path.abspath(kwargs.get('key_path'))
        else:
            if kwargs.get('pubkey'):
                self.key_path = os.path.abspath(kwargs.get('pubkey'))
        if kwargs.get('user_sha'):
            self.user_sha = kwargs.get('user_sha').lower()
        if kwargs.get('erased_val') is not None:
            self.erased_val = int(str(kwargs.get('erased_val')), 0)
        if kwargs.get('slot_size') is not None:
            self.slot_size = int(str(kwargs.get('slot_size')), 0)
        if kwargs.get('header_size') is not None:
            self.header_size = int(str(kwargs.get('header_size')), 0)
        if kwargs.get('align'):
            self.align = int(str(kwargs.get('align')), 0)
        if kwargs.get('max_align'):
            self.max_align = int(str(kwargs.get('max_align')), 0)

        self.public_key_format = str(
            kwargs.get('public_key_format', 'hash')
        ).lower()
        if self.public_key_format not in ['hash', 'full']:
            raise ValueError('Unexpected value for public-key-format: %s')

        self.pubkey_encoding = str(
            kwargs.get('pubkey_encoding', 'der').lower()
        )
        if self.pubkey_encoding not in ['der', 'raw']:
            raise ValueError('Unexpected value for pubkey-encoding: %s')

        self.signature_encoding = str(
            kwargs.get('signature_encoding', 'asn1').lower()
        )
        if self.signature_encoding not in ['asn1', 'raw']:
            raise ValueError('Unexpected value for signature-encoding: %s')

        self.pad = kwargs.get('pad', self.pad)
        self.confirm = kwargs.get('confirm', self.confirm)
        self.test = kwargs.get('test', self.test)
        self.overwrite_only = kwargs.get('overwrite_only', self.overwrite_only)
        self.boot_record = kwargs.get('boot_record', self.boot_record)
        if kwargs.get('min_erase_size'):
            self.min_erase_size = int(str(kwargs.get('min_erase_size')), 0)
        if kwargs.get('hex_addr') is not None:
            self.hex_addr = int(str(kwargs.get('hex_addr')), 0)
        if kwargs.get('load_addr') is not None:
            self.load_addr = int(str(kwargs.get('load_addr')), 0)
        if kwargs.get('rom_fixed') is not None:
            self.rom_fixed = int(str(kwargs.get('rom_fixed')), 0)
        self.max_sectors = kwargs.get('max_sectors', self.max_sectors)
        self.save_enctlv = kwargs.get('save_enctlv', self.save_enctlv)
        self.image_version = kwargs.get('image_version', self.image_version)
        if kwargs.get('security_counter') is not None:
            self.security_counter = int(str(kwargs.get('security_counter')), 0)
        self.dependencies = kwargs.get('dependencies')
        self.encrypt = kwargs.get('encrypt')
        self.decrypted = kwargs.get('decrypted')
        self.endian = kwargs.get('endian', self.endian)
        if kwargs.get('tlv'):
            self.tlv.extend(kwargs.get('tlv'))
        self.prot_tlv.extend(self._get_config_tlvs(kwargs))
        if kwargs.get('prot_tlv'):
            self.prot_tlv.extend(kwargs.get('prot_tlv'))
        if kwargs.get('remove_tlv'):
            self.remove_tlv.extend(kwargs.get('remove_tlv'))
        self.enckey = kwargs.get('enckey')
        if kwargs.get('enckey_role'):
            self.enckey_role = kwargs.get('enckey_role').lower()
        if kwargs.get('encrypt_addr') is not None:
            self.encrypt_addr = int(str(kwargs.get('encrypt_addr')), 0)
        if kwargs.get('nonce_output'):
            self.nonce_output = kwargs.get('nonce_output')
        self.kdf = kwargs.get('kdf')
        if kwargs.get('random_iv') is not None:
            self.random_iv = kwargs.get('random_iv')
        self.ml_dsa_mode = kwargs.get('ml_dsa_mode', self.ml_dsa_mode).lower()

    def _validate_args(self):
        """
        Validates the integrity and correctness of arguments
        """
        self._validate_role()
        if self.enckey_role in ('aes-kw', 'cmac-kdf') and not self.enckey:
            raise ValueError(
                f"Missing encryption key for role '{self.enckey_role}'")
        if not self.random_iv and self._xip_encryption_enabled():
            raise ValueError(
                'XIP encryption (encrypt-addr) requires random IV. '
                'Remove --no-random-iv or --encrypt-addr')
        if self._is_smif7_role():
            self._validate_smif7_args()

    def _is_xip_role(self) -> bool:
        """Checks whether the encryption key role is an XIP role"""
        return xip_role(self.enckey_role) is not None

    def _is_smif7_role(self) -> bool:
        """Checks whether the role is XIP-AES-CCM"""
        return self._is_xip_role() and xip_role(self.enckey_role) \
            != xip_role('xip')

    def _validate_role(self):
        """Validates the encryption key role name"""
        if not (self._is_xip_role()
                or self.enckey_role in ('aes-kw', 'cmac-kdf')):
            raise ValueError(
                f"Unsupported encryption key role '{self.enckey_role}'. "
                f"Expected one of: {', '.join(XIP_ROLES)}, aes-kw, cmac-kdf")

    def _validate_smif7_args(self):
        """Validates the arguments for the XIP-AES-CCM role"""
        role = self.enckey_role.upper()
        if self.encrypt_addr is None:
            raise ValueError(
                f"Role '{role}' requires the encryption address: the "
                f"slot offset in the external memory (e.g. 0x100000)")
        if not self.encrypt:
            raise ValueError(
                f"Role '{role}' requires an ECDSA P-256 public "
                f"encryption key")
        if (self.encrypt_addr + self.header_size) % 16:
            raise ValueError(
                f"Encryption address + header size must be 16-byte "
                f"aligned for role '{role}'")
        if self.encrypt_addr % _AES_CCM_REGION_ALIGNMENT:
            raise ValueError(
                f"Encryption address {self.encrypt_addr:#x} must be "
                f"{_AES_CCM_REGION_ALIGNMENT}-byte aligned for role '{role}'")

    def _check_smif7_keys(self, encrypt_key):
        """Checks the key types required for the XIP-AES-CCM role
        @param encrypt_key: Loaded encryption key
        """
        role = self.enckey_role.upper()
        if not (isinstance(encrypt_key, (ec.EllipticCurvePublicKey,
                                         ec.EllipticCurvePrivateKey))
                and encrypt_key.curve.name == 'secp256r1'):
            raise ValueError(
                f"Role '{role}' requires an ECDSA P-256 encryption key")
        if self.key is not None and not isinstance(
                self.key, (ec.EllipticCurvePrivateKey,
                           ec.EllipticCurvePublicKey)):
            raise ValueError(
                f"Role '{role}' requires an ECDSA signing key")

    def _xip_encryption_enabled(self) -> bool:
        """Checks whether XIP encryption is used. For XIP-AES-CTR,
        encryption address 0 means no XIP encryption
        """
        if not self._is_xip_role() or self.encrypt_addr is None:
            return False
        return bool(self.encrypt_addr) or self._is_smif7_role()

    def _signs_ciphertext(self) -> bool:
        """Checks whether the image is encrypted before it is signed"""
        return (self._xip_encryption_enabled()
                and xip_encryptor_class(self.enckey_role).encrypt_before_sign)

    def sign_image(self, image: str, **kwargs) -> Union[str, Image]:
        """Signs image. Optionally encrypts the image
        @param image: The path to the image to sign
        @param kwargs:
            :output: The path where to save signed image
            :key_path: The key used to sign the image
            :image_config: The path to the image configuration file
            :erased_val: The value, which is read back from erased flash
            :header_size: Header size of the MCUboot format image
            :slot_size: Maximum slot size
            :min_erase_size: Minimum erase size
            :image_version: Sets image version in the image header
            :security_counter: Specify the value of security counter. Use the
                               'auto' keyword to automatically generate it from
                               the image version
            :align: Flash alignment
            :public_key_format: Public key format
            :pubkey_encoding: Public key encoding
            :signature_encoding: Signature encoding
            :pad: Add padding to the image trailer
            :confirm: Add image OK status to trailer
            :overwrite_only: Use overwrite mode instead of swap
            :boot_record: Create CBOR encoded boot record TLV
            :hex_addr: Adjust the address in the hex output file
            :dependencies: Add dependence on another image.
                           Format: "(<image_ID>,<image_version>), ... "
            :encrypt: Encrypt image using the provided public key
            :endian: Byte order
            :prot_tlv: Protected TLVs
            :tlv: Non-Protected TLVs
            :remove_tlv: TLV ID list to remove
            :allow_signed: Allows signing already signed image
            :enckey: Encryption key
            :enckey_role: Encryption key role: 'xip' (same as
                          'xip-aes-ctr'), 'xip-aes-ccm', 'aes-kw' or
                          'cmac-kdf'. For 'xip-aes-ccm', encrypt_addr
                          is the slot offset in the external memory
            :encrypt_addr: Starting address for data encryption
            :nonce_output: The path where to save the nonce
            :kdf: Key derivation function name
            :random_iv: Use random HKDF salt and AES IVs for ECIES
                        encryption (default). Set False to produce the
                        upstream MCUboot compatible ENC TLV
        @return: Either path to the signed file if 'output' argument is
        specified, otherwise the image object
        """
        if not kwargs.get('allow_signed'):
            img = Image(image)
            if img.is_signed:
                raise ValueError(
                    'Signature not added. The image has been already signed')

        self.initialize(kwargs)
        self._validate_args()

        try:
            self.key = self.load_private_key(self.key_path)
        except ValueError as e:
            raise ValueError(
                f"Failed to open the key '{self.key_path}'") from e

        if isinstance(self.key, LmsPrivateKey) and self.key.is_exhausted():
            logger.error('LMS key is exhausted. No available signatures left')
            raise ValueError('LMS key is exhausted')
        elif isinstance(self.key, XMSSPrivateKey):
            if self.key.is_exhausted():
                logger.error('XMSS key is exhausted.'
                             'No available signatures left')
                raise ValueError('XMSS key is exhausted')
            logger.info('Generating a signature. This may take a while')

        img = self._sign(image)

        if isinstance(self.key, LmsPrivateKey):
            with open(self.key_path, "wb") as lms_f:
                lms_f.write(self.key.serialize())
            logger.info('LMS private key updated')
            logger.info('Signature attempt %d of %d',
                        self.key.q, self.key.maxSignatures())
        elif isinstance(self.key, XMSSPrivateKey):
            with open(self.key_path, "wb") as xmss_f:
                xmss_f.write(self.key.serialize())
            logger.info('XMSS private key updated')
            logger.info('Signature attempt %d of %d',
                        self.key.attempt, self.key.max_signatures())

        if isinstance(img, str):
            if self.encrypt or self.enckey:
                logger.info(
                    'Image signed and encrypted successfully (%s)', img)
            else:
                logger.info('Image signed successfully (%s)', img)

        return img

    def add_metadata(self, image, **kwargs):
        """Adds MCUboot metadata to the image. Optionally encrypts
        the image
        @param image: The path to the image to add the metadata
        @param kwargs:
            :output: The path where to save unsigned image with metadata
            :decrypted: The path where to save decrypted image payload
            :image_config: The path to the image configuration file
            :erase_val: The value, which is read back from erased flash
            :header_size: Header size of the MCUboot format image
            :slot_size: Maximum slot size
            :min_erase_size: Minimum erase size
            :image_version: Sets image version in the image header
            :security_counter: Specify the value of security counter. Use the
                               'auto' keyword to automatically generate it from
                               the image version
            :align: Flash alignment
            :pubkey: Public key
            :public_key_format: Public key format
            :pubkey_encoding: Public key encoding
            :pad: Add padding to the image trailer
            :confirm: Add image OK status to trailer
            :overwrite_only: Use overwrite mode instead of swap
            :boot_record: Create CBOR encoded boot record TLV
            :hex_addr: Adjust the address in the hex output file
            :dependencies: Add dependence on another image.
                           Format: "(<image_ID>,<image_version>), ... "
            :encrypt: Encrypt image using the provided public key
            :endian: Byte order
            :prot_tlv: Protected TLVs
            :tlv: Non-Protected TLVs
            :remove_tlv: TLV ID list to remove
            :enckey: Encryption key
            :enckey_role: Encryption key role: 'xip', 'xip-aes-ctr',
                          'xip-aes-ccm', 'aes-kw' or 'cmac-kdf'. For
                          'xip-aes-ccm' the encrypted image is signed,
                          so the decrypted image is not saved
            :encrypt_addr: Starting address for data encryption
            :nonce_output: The path where to save the nonce
            :random_iv: Use random HKDF salt and AES IVs for ECIES
                        encryption (default). Set False to produce the
                        upstream MCUboot compatible ENC TLV
        @return: Different results based on input parameters:
                  - (output, None) - if the 'output' argument is provided
                  - (output, decrypted) - if the 'output' argument is provided
                    and encryption is used
                  - (Image, None) - if the 'output' argument is not provided
                  - (Image, Image) - if the 'output' argument is not
                    provided and encryption is used
        """
        self.initialize(kwargs)
        self._validate_args()

        if self.key_path:
            self.key = self.load_public_key(self.key_path)

        signs_ciphertext = self._signs_ciphertext()
        save_decrypted = (self.encrypt or self.enckey) and not signs_ciphertext
        if save_decrypted:
            if not isinstance(self.output, type(self.decrypted)):
                raise ValueError("Arguments 'output' and 'decrypted' must be "
                                 "initialized together")

        img = self._sign(image)

        if isinstance(img, str):
            logger.info("Image saved to '%s'", img)

        decrypted = None

        if signs_ciphertext:
            if self.decrypted:
                logger.warning(
                    "Decrypted image is not saved: with role '%s' the "
                    "encrypted image is signed", self.enckey_role.upper())
            logger.info(
                'The signature covers the encrypted image. Sign the '
                'payload of this image with the HSM')
        elif self.encrypt or self.enckey:
            if isinstance(img, Image):
                with open(image, 'rb') as rf:
                    repl = rf.read()
                decrypted = self.replace_image_body(img.data, repl,
                                                    self.header_size,
                                                    erased_val=self.erased_val)
                decrypted = Image(decrypted)
            else:
                if image.endswith('.hex'):
                    with tempfile.NamedTemporaryFile(dir=os.path.dirname(image),
                                                     suffix='.bin',
                                                     delete=False) as tf:
                        temp_bin = tf.name
                    self.hex2bin(image, temp_bin)
                    self.replace_image_body(img, temp_bin, self.header_size,
                                            erased_val=self.erased_val,
                                            output=self.decrypted)
                    os.unlink(temp_bin)
                else:
                    self.replace_image_body(
                        img, image, self.header_size,
                        erased_val=self.erased_val,
                        output=self.decrypted)
                decrypted = self.decrypted
                logger.info(
                    "Saved decrypted image to '%s'", os.path.abspath(decrypted))
                logger.info(
                    'Image signature is calculated based on decrypted data. '
                    'Ensure the decrypted image is used for signing with HSM')

        return img, decrypted

    @staticmethod
    def extract_payload(image, output=None) -> Union[str, bytes]:
        """Extracts a part to be signed from MCUboot image
        @param image: Path to the image with MCUboot metadata or the image bytes
        @param output: The path where to save the payload
        @return: Payload bytes
        """
        img = Image(image)
        if not img.has_metadata:
            raise ValueError('The image does not have metadata')
        if output:
            with open(output, 'wb') as f:
                f.write(img.payload)
            logger.info("Saved image payload to '%s'", os.path.abspath(output))
        return img.payload

    @staticmethod
    def add_signature(image, signature, alg, output=None):
        """Adds ECDSA signature into MCUboot image
        @param image: Path to the image with MCUboot metadata or the image bytes
        @param signature: Path to the binary containing signature or
        the signature bytes
        @param alg: Signature algorithm
        @param output: The path where to save the payload
        @return: Signed image bytes
        """
        img = Image(image)
        if not img.has_metadata:
            raise ValueError('The image does not have metadata')
        sig_bytes = b''
        if isinstance(signature, bytes):
            sig_bytes = signature
        else:
            with open(signature, 'rb') as f:
                sig_bytes = f.read()

        if alg in ('ECDSA-P256', 'ECDSA-P384', 'ECDSA-P521'):
            tag = TLV_VALUES['ECDSASIG']
        elif alg == 'RSA2048':
            tag = TLV_VALUES['RSA2048']
        elif alg == 'RSA3072':
            tag = TLV_VALUES['RSA3072']
        elif alg == 'RSA4096':
            tag = TLV_VALUES['RSA4096']
        elif alg == 'LMS':
            tag = TLV_VALUES['LMS_SIG']
        elif alg == 'XMSS':
            tag = TLV_VALUES['XMSS_SIG']
        elif alg == 'ML-DSA':
            if len(sig_bytes) == 2420:
                tag = TLV_VALUES['ML_DSA_44_SIG']
            elif len(sig_bytes) == 3309:
                tag = TLV_VALUES['ML_DSA_65_SIG']
            elif len(sig_bytes) == 4627:
                tag = TLV_VALUES['ML_DSA_87_SIG']
            else:
                raise ValueError(
                    f'Invalid ML-DSA signature length: {len(sig_bytes)}'
                )
        elif alg == 'HASH-ML-DSA':
            if len(sig_bytes) == 2420:
                tag = TLV_VALUES['HASH_ML_DSA_44_SIG']
            elif len(sig_bytes) == 3309:
                tag = TLV_VALUES['HASH_ML_DSA_65_SIG']
            elif len(sig_bytes) == 4627:
                tag = TLV_VALUES['HASH_ML_DSA_87_SIG']
            else:
                raise ValueError(
                    f'Invalid HASH-ML-DSA signature length: {len(sig_bytes)}'
                )
        else:
            raise ValueError('Unsupported signature algorithm')

        img.remove_tlv(tag)
        tlv_signature = TLV(tag, sig_bytes)
        img.add_tlv(tlv_signature)

        if img.is_upgrade():
            img.trailer = img.trailer[TLV_INFO_SIZE + tlv_signature.length:]

        if output:
            with open(output, 'wb') as f:
                f.write(img.data)
            logger.info("Saved image to '%s'", os.path.abspath(output))
        return img.data

    @staticmethod
    def verify_image(image, key):
        """Verifies the image with a key
        @param image: The file to verify
        @param key: Verification key
        @return: True if success, otherwise False
        """
        img = image if isinstance(image, Image) else Image(image)

        if not img.is_signed:
            if isinstance(image, Image):
                raise ValueError('Image is not signed')
            raise ValueError(f"Image is not signed '{os.path.abspath(image)}'")

        pubkey = SignTool.load_public_key(key)
        result = img.verify(pubkey)

        if result:
            logger.info('Image verified successfully')
        else:
            logger.error('Invalid image signature')

        return result

    def _sign(self, image):
        temp_out = None
        if not self.output:
            temp_out = tempfile.NamedTemporaryFile(suffix='.bin', delete=False)
            temp_out.close()
            self.output = temp_out.name
            logger.debug("Created temporary file '%s'", self.output)

        encryptor = None
        if self._xip_encryption_enabled():
            encrypt_arg = self.load_key(self.encrypt) if self.encrypt else None
            encryptor_cls = xip_encryptor_class(self.enckey_role)
            plainkey = self.enckey
            if self._is_smif7_role():
                self._check_smif7_keys(encrypt_arg)
                plainkey = self.enckey or os.urandom(16)
            encryptor = encryptor_cls(
                initial_counter=self.encrypt_addr + self.header_size,
                nonce=None,
                plainkey=plainkey,
                nonce_output=self.nonce_output,
                region_base=self.encrypt_addr
            )
        elif self.enckey_role in ('aes-kw', 'cmac-kdf'):
            if isinstance(self.enckey, bytes):
                encrypt_arg = self.enckey
            else:
                encrypt_arg = load_enckey(self.enckey)
        else:
            encrypt_arg = self.load_key(self.encrypt) if self.encrypt else None

        args = {
            'key': self.key if self.key else None,
            'public_key_format': self.public_key_format,
            'align': self.align,
            'max_align': self.max_align,
            'version': self.image_version,
            'pad_sig': False,
            'header_size': self.header_size,
            'pad_header': True,
            'slot_size': self.slot_size,
            'pad': self.pad,
            'confirm': self.confirm,
            'test': self.test,
            'max_sectors': self.max_sectors,
            'overwrite_only': self.overwrite_only,
            'endian': self.endian,
            'infile': image,
            'outfile': self.output,
            'dependencies': self.dependencies,
            'load_addr': self.load_addr,
            'hex_addr': self.hex_addr,
            'erased_val': str(self.erased_val),
            'save_enctlv': self.save_enctlv,
            'security_counter': self.security_counter,
            'boot_record': self.boot_record,
            'custom_tlv': self.prot_tlv,
            'custom_tlv_unprotected': self.tlv,
            'rom_fixed': self.rom_fixed,
            'use_random_iv': self.random_iv and (
                self.encrypt is not None or encryptor is not None),
            'encrypt': encrypt_arg,
            'image_addr': self.encrypt_addr or 0,
            'encryptor': encryptor,
            'kdf': self.kdf,
            'enckey_role': self.enckey_role.lower(),
            'user_sha': self.user_sha,
            'ml_dsa_mode': self.ml_dsa_mode
        }

        try:
            self._call_imgtool_sign(args)
        except Exception:
            logger.error('Signature not added')
            logger.error('imgtool finished execution with errors')
            logger.info('Ref. %s/blob/master/docs/README_ERRORS.md'
                        '#image-size-exceeds-requested-size',
                        PkgData.pkg_github_url())
            raise

        self._postprocess_tlvs(self.output)
        if not self.validate_trailer(self.output):
            os.unlink(self.output)
            logger.warning(
                'To prevent the image validation failure by MCUboot, '
                'ensure that header + body + protected TLVs + TLVs of the '
                'resulting image do not overlap with the last sector of '
                'memory, where the trailer is located.')
            raise ValueError('The header + body + protected TLVs + TLVs '
                             'overlap with the trailer sector')
        img = None
        if temp_out:
            img = Image(self.output)
            os.unlink(self.output)
            logger.debug("Deleted temporary file '%s'", self.output)
            self.output = None

        return self.output if self.output else img

    @staticmethod
    def _get_config_tlvs(kwargs) -> list:
        image_config = kwargs.get('image_config')
        tlvs = {}
        if image_config:
            if os.path.isfile(image_config):
                tlvs = ImageConfigParser.get_image_tlvs(image_config)
            else:
                raise FileNotFoundError(
                    f"Image configuration file '{image_config}' not found")
        return list(tlvs.items())

    def validate_trailer(self, bin_file):
        """
        Checks whether there is only trailer data in the last sector
        of the image. Only trailer should be present in the last sector
        of the slot, otherwise the image will not be validated by MCUboot.
        @param bin_file: Input file to validate
        @return: True if there is only trailer data in the last sector
        of the image, False if not
        """
        if self.overwrite_only:
            return True
        img = Image(bin_file, endian=self.endian)

        if self.slot_size % self.min_erase_size:
            sectors = self.slot_size / self.min_erase_size + 1
            max_image_size = self.min_erase_size * sectors
        else:
            max_image_size = self.slot_size

        return img.header_size + img.body_size + img.protected_tlv_length + \
            img.tlv_length <= max_image_size - self.min_erase_size

    def _postprocess_tlvs(self, bin_file):
        """Updates TLVs added by imgtool according to specified options"""
        img = None
        if self.key:
            img = Image(bin_file)
            self._postprocess_key_tlv(img)
            self._postprocess_signature_tlv(img)

        if self.remove_tlv:
            if not img:
                img = Image(bin_file)
            for tag in self.remove_tlv:
                img.remove_tlv(int(str(tag), 0))

        if img and self.pad:
            img.trailer = bytes(
                [self.erased_val] * (self.slot_size - img.size)) + img.trailer

        if img:
            img.save(bin_file, hex_addr=self.hex_addr)

    def _postprocess_key_tlv(self, img):
        """Replaces public key or its hash to raw data if the raw
        encoding is specified
        """
        if self.pubkey_encoding == 'raw':
            if not isinstance(self.key, (
                    ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
                raise ValueError("The 'raw' encoding of the public key "
                                 "is supported for EC key only")

            pub = ECHandler.raw_format(self.key)

            if self.public_key_format == 'hash':
                if self.key.key_size == 256:
                    sha = hashlib.sha256()
                elif self.key.key_size == 384:
                    sha = hashlib.sha384()
                elif self.key.key_size == 521:
                    sha = hashlib.sha512()
                else:
                    raise ValueError(
                        f'Unsupported key length {self.key.key_size}'
                    )
                sha.update(pub)
                digest = sha.digest()
                img.remove_tlv(TLV_VALUES['KEYHASH'])
                img.add_tlv(TLV(TLV_VALUES['KEYHASH'], digest))
            else:
                img.remove_tlv(TLV_VALUES['PUBKEY'])
                img.add_tlv(TLV(TLV_VALUES['PUBKEY'], pub))

    def _postprocess_signature_tlv(self, img):
        """Replaces signature to raw data if the raw encoding is
        specified.
        Removes signature TLV placeholder if a public key is specified.
        imgtool adds signature TLV placeholder, which is necessary for
        the correct padding size calculation for PSoC 64 upgrade image.
        This placeholder is not needed for the general sign tool
        """
        if not self.is_supported_private_key(self.key):
            img.remove_tlv(TLV_VALUES['ECDSASIG'])
            img.remove_tlv(TLV_VALUES['RSA2048'])
            img.remove_tlv(TLV_VALUES['RSA3072'])
            img.remove_tlv(TLV_VALUES['RSA4096'])
            img.remove_tlv(TLV_VALUES['ED25519'])
            img.remove_tlv(TLV_VALUES['LMS_SIG'])
            img.remove_tlv(TLV_VALUES['XMSS_SIG'])

        if self.signature_encoding == 'raw':
            sig_tlv = img.tlv_by_tag(TLV_VALUES['ECDSASIG'])
            if sig_tlv:
                r, s = ECHandler.asn1_to_rs(sig_tlv.value, self.key.key_size)
                img.remove_tlv(sig_tlv.tag)
                img.add_tlv(TLV(sig_tlv.tag, r + s))
