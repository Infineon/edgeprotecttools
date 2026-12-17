# Changelog
All notable changes to this project will be documented in this file.

## 3.0.0
### Added
- Support for Pure ML-DSA signature mode for signing and verification
- Support runtime variable interpolation via the `--set` option in MXS22 JSON configuration files used for provisioning, reprovisioning, and multi-image CBOR commands.
- Support for `XIP-AES-CCM` encryption key role for XIP encryption with AES-CCM authentication tags
- Support for ML-DSA signing and verification for `COSE_Sign1` and `COSE_Sign` formats
- Support for ML-DSA algorithms in the `--algorithm` option of the MXS22 `create-provisioning-packet` command for signing provisioning packets with HSM

### Changed
- BACKWARDS INCOMPATIBLE: Default ML-DSA signature mode changed from `hash-ml-dsa` to `pure-ml-dsa` for signing and verification commands. Use `sign-image` command with `--ml-dsa-mode hash-ml-dsa` option to use the previous behavior

## 2.4.0
### Added
- CYW559xx OEM provisioning accepts `ASSET_AUTOGEN_KEY` for `provisioning_key`

## 2.3.0
### Added
- Support for PSOC™ Control C3 - PSC3P7xx, PSC3M7xx, PSC3P8xx, PSC3M8xx

### Changed
- PSOC™ Control C3 P6/M6: Aligned the default policy DFU configuration and listen-window value with the silicon defaults

## 2.2.0
### Added
- Added native Apple Silicon (ARM) support for the macOS package
- Added configurable DFU transfer data length for serial interfaces; default remains 0x10

## 2.1.0
### Added
- PSOC™ Control C3 P6/M6 support

## 2.0.0
### Added
- PSOC™ Edge E8x B1 revision support
- PSOC™ Edge E8x B1 is now the default revision for pse8xs2 and pse8xs4 target families
- Support for XMC5000 device

## 1.7.0
### Added
- Support for LMS, XMSS, and ML-DSA PQC algorithms (key generation, signing, and verification)
- Added "sign" command for signing any binary data
- PSOC™ Control C3 secure key installation

## 1.6.1
### Changed
- Optimized encryption algorithm for faster processing of large images using ECB cipher mode

## 1.6.0
### Added
- Support for PSOC™ Edge E81, E82, E83, E84 series
- Support for AIROC™ CYW89829 B1 MCU
- Signer/Combiner symbol file feature for variable interpolation
- Intel HEX regions relocation feature

### Changed
- PSOC™ Control C3: "listen_window" value from "1 ms" to "2 ms" in "policy_oem_provisioning.json"
- CYW559xx: Align the certificate chain address in the OTA image to a 256-byte boundary

## 1.5.0
### Added
- CYW559xx device erase command
- CYW559xx custom encryption IV
- CYW20829 encryption in NORMAL_NO_SECURE LCS

### Changed
- Dropped support for Python 3.8

## 1.4.0
### Added
- Support for AIROC™ CYW20829 revision B1
- Application encryption for AIROC™ CYW559xx
- OTA image generation for AIROC™ CYW559xx

### Changed
- PSOC™ Control C3 integrity exam certificate
- Replaced lief package with pyelftools

## 1.3.0
### Added
- X.509 certificates generation and verification
- Device certificate generation for CYW559xx

## 1.2.0
### Added
- Support for PSOC C3 device
- Reading device CSR from CYW559xx

## 1.1.0
### Added
- Support for CYW559xx device

## 1.0.0
### Added
- Backward compatibility with the [CySecureTools 6.1.0](https://github.com/Infineon/cysecuretools) package
- Combiner/Signer tool
