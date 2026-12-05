""""""

import base64
import os

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class AESCipher:
    """Cipher module for Tuya communication."""

    def __init__(self, key):
        """Initialize a new AESCipher."""
        self.block_size = 16
        self.key = key
        self.cipher = Cipher(algorithms.AES(key), modes.ECB(), default_backend())

    def encrypt(self, raw, use_base64=True, pad=True, iv=False, header=None):
        """Encrypt data to be sent to device."""
        if iv:
            if iv is True:
                iv = os.urandom(12)
            encryptor = Cipher(algorithms.AES(self.key), modes.GCM(iv)).encryptor()
            if header:
                encryptor.authenticate_additional_data(header)
            crypted_text = encryptor.update(raw) + encryptor.finalize()
            crypted_text = iv + crypted_text + encryptor.tag
        else:
            encryptor = self.cipher.encryptor()
            if pad:
                raw = self._pad(raw)
            crypted_text = encryptor.update(raw) + encryptor.finalize()
        return base64.b64encode(crypted_text) if use_base64 else crypted_text

    def decrypt(
        self, enc, use_base64=True, decode_text=True, iv=False, header=None, tag=None
    ):
        """Decrypt data from device."""
        if not iv:
            if use_base64:
                enc = base64.b64decode(enc)

        if iv:
            if iv is True:
                iv = enc[:12]
                enc = enc[12:]
            if tag is None:
                raise ValueError("GCM decryption requires an authentication tag")
            decryptor = Cipher(algorithms.AES(self.key), modes.GCM(iv, tag)).decryptor()
            if header:
                decryptor.authenticate_additional_data(header)
            raw = decryptor.update(enc) + decryptor.finalize()
        else:
            decryptor = self.cipher.decryptor()
            raw = decryptor.update(enc) + decryptor.finalize()
            raw = self._unpad(raw)

        return raw.decode("utf-8") if decode_text else raw

    def _pad(self, data):
        padnum = self.block_size - len(data) % self.block_size
        return data + padnum * chr(padnum).encode()

    @staticmethod
    def _unpad(data):
        return data[: -ord(data[len(data) - 1 :])]
