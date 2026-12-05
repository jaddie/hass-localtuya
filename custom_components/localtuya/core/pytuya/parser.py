"""Tuya messages parser."""

import binascii
import hmac
import logging
import struct
from hashlib import sha256

from cryptography.exceptions import InvalidTag

from .cipher import AESCipher
from .const import Affix, MessagesFormat, TuyaHeader, TuyaMessage

_LOGGER = logging.getLogger(__name__)


def pack_message(msg: TuyaMessage, hmac_key: bytes = None):
    """Pack a TuyaMessage into bytes."""
    if msg.prefix == Affix.prefix_55aa.value:
        header_fmt = MessagesFormat.HEADER_55AA
        end_fmt = MessagesFormat.END_HMAC if hmac_key else MessagesFormat.END_55AA
        msg_len = len(msg.payload) + struct.calcsize(end_fmt)
        header_data = (msg.prefix, msg.seqno, msg.cmd, msg_len)
    elif msg.prefix == Affix.prefix_6699.value:
        if not hmac_key:
            raise TypeError("key must be provided to pack 6699-format messages")
        header_fmt = MessagesFormat.HEADER_6699
        end_fmt = MessagesFormat.END_6699
        msg_len = len(msg.payload) + (struct.calcsize(end_fmt) - 4) + 12
        if type(msg.retcode) == int:
            msg_len += struct.calcsize(MessagesFormat.RETCODE)
        header_data = (msg.prefix, 0, msg.seqno, msg.cmd, msg_len)
    else:
        raise ValueError(
            "pack_message() cannot handle message format %08X" % msg.prefix
        )

    # Create full message excluding CRC and suffix
    data = struct.pack(header_fmt, *header_data)

    if msg.prefix == Affix.prefix_6699.value:
        cipher = AESCipher(hmac_key)
        if type(msg.retcode) == int:
            raw = struct.pack(MessagesFormat.RETCODE, msg.retcode) + msg.payload
        else:
            raw = msg.payload
        data2 = cipher.encrypt(
            raw,
            use_base64=False,
            pad=False,
            iv=True if not msg.iv else msg.iv,
            header=data[4:],
        )
        data += data2 + Affix.suffix_6699.bin
    else:
        data += msg.payload
        if hmac_key:
            crc = hmac.new(hmac_key, data, sha256).digest()
        else:
            crc = binascii.crc32(data) & 0xFFFFFFFF
        # Calculate CRC, add it together with suffix
        data += struct.pack(end_fmt, crc, Affix.suffix_55aa.value)

    return data


def unpack_message(
    data: bytes, hmac_key=None, header=None, no_retcode=False, logger=_LOGGER
):
    """Unpack bytes into a TuyaMessage."""
    if header is None:
        header = parse_header(data, logger)

    retcode_size = struct.calcsize(MessagesFormat.RETCODE)
    if header.prefix == Affix.prefix_55aa.value:
        header_len = struct.calcsize(MessagesFormat.HEADER_55AA)
        end_fmt = MessagesFormat.END_HMAC if hmac_key else MessagesFormat.END_55AA
        suffix_expected = Affix.suffix_55aa.value
        minimum_payload = 0 if no_retcode else retcode_size
    elif header.prefix == Affix.prefix_6699.value:
        if not hmac_key:
            raise TypeError("key must be provided to unpack 6699-format messages")
        header_len = struct.calcsize(MessagesFormat.HEADER_6699)
        end_fmt = MessagesFormat.END_6699
        suffix_expected = Affix.suffix_6699.value
        minimum_payload = 12 + (retcode_size if no_retcode is False else 0)
    else:
        raise DecodeError(f"Unsupported frame prefix {header.prefix:08X}")

    end_len = struct.calcsize(end_fmt)
    if header.total_length < header_len + end_len + minimum_payload:
        raise DecodeError("Frame is too short for its format")
    if len(data) < header.total_length:
        raise DecodeError("Incomplete frame")

    trailer_start = header.total_length - end_len
    crc, suffix = struct.unpack_from(end_fmt, data, trailer_start)
    if suffix != suffix_expected:
        raise DecodeError("Invalid frame suffix")

    payload = data[header_len:trailer_start]
    iv = None
    if header.prefix == Affix.prefix_55aa.value:
        if hmac_key:
            digest = hmac.new(hmac_key, data[:trailer_start], sha256).digest()
            if not hmac.compare_digest(crc, digest):
                raise DecodeError("Invalid frame HMAC")
        elif crc != (binascii.crc32(data[:trailer_start]) & 0xFFFFFFFF):
            raise DecodeError("Invalid frame CRC")
        has_retcode = not no_retcode
    else:
        iv, ciphertext = payload[:12], payload[12:]
        try:
            payload = AESCipher(hmac_key).decrypt(
                ciphertext,
                use_base64=False,
                decode_text=False,
                iv=iv,
                header=data[4:header_len],
                tag=crc,
            )
        except (InvalidTag, ValueError) as ex:
            raise DecodeError("Invalid GCM frame") from ex

        has_retcode = no_retcode is False or (
            no_retcode is None
            and payload[0:1] != b"{"
            and payload[retcode_size : retcode_size + 1] == b"{"
        )

    retcode = 0
    if has_retcode:
        retcode = struct.unpack_from(MessagesFormat.RETCODE, payload)[0]
        payload = payload[retcode_size:]

    return TuyaMessage(
        header.seqno, header.cmd, retcode, payload, crc, True, header.prefix, iv
    )


def parse_header(data: bytes, logger=_LOGGER):
    """Unpack bytes into a TuyaHeader."""
    if data[:4] == Affix.prefix_6699.bin:
        fmt = MessagesFormat.HEADER_6699
    elif data[:4] == Affix.prefix_55aa.bin:
        fmt = MessagesFormat.HEADER_55AA
    else:
        raise DecodeError("Unknown frame prefix")

    header_len = struct.calcsize(fmt)

    if len(data) < header_len:
        raise DecodeError("Incomplete frame header")

    unpacked = struct.unpack(fmt, data[:header_len])
    prefix = unpacked[0]

    if prefix == Affix.prefix_55aa.value:
        prefix, seqno, cmd, payload_len = unpacked
        total_length = payload_len + header_len
    elif prefix == Affix.prefix_6699.value:
        prefix, _, seqno, cmd, payload_len = unpacked
        total_length = payload_len + header_len + len(Affix.suffix_6699.bin)
    else:
        raise DecodeError("Unknown frame prefix")

    # sanity check. currently the max payload length is somewhere around 300 bytes
    if payload_len > 2000:
        raise DecodeError(f"Frame payload exceeds 2000 bytes: {payload_len}")

    return TuyaHeader(prefix, seqno, cmd, payload_len, total_length)


class DecodeError(Exception):
    """Specific Exception caused by decoding error."""

    pass
