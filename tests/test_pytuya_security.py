"""Regression tests for Tuya LAN frame integrity and session authentication."""

import asyncio
import hmac
import logging
import struct
from hashlib import sha256
from unittest.mock import Mock, patch

import pytest

from custom_components.localtuya.core.pytuya import (
    EmptyListener,
    MessageDispatcher,
    TuyaProtocol,
    parser,
)
from custom_components.localtuya.core.pytuya.cipher import AESCipher
from custom_components.localtuya.core.pytuya.const import (
    Affix,
    CMDType,
    MessagesFormat,
    TuyaMessage,
)

KEY = b"network-test-key"
REMOTE_NONCE = b"test-device-seed"


async def test_heartbeat_accepts_reply_during_write():
    listener = EmptyListener()
    protocol = TuyaProtocol("test-device", KEY.decode(), 3.5, True, listener)
    protocol.dispatcher.session_ready = True
    transport = Mock()
    transport.is_closing.return_value = False
    protocol.connection_made(transport)
    transport.write.side_effect = lambda _: protocol.data_received(
        device_frame(3.5, CMDType.HEART_BEAT, b"")
    )

    await asyncio.wait_for(protocol.heartbeat(), timeout=1)

    transport.write.assert_called_once()
    assert protocol.is_connected
    assert not protocol.dispatcher.listeners


@pytest.mark.parametrize("heartbeat_replies", (False, True))
async def test_heartbeat_does_not_interfere_with_pending_status(heartbeat_replies):
    dispatcher = MessageDispatcher("test-device", Mock(), 3.5, KEY)
    dispatcher.session_ready = True
    status_request = asyncio.ensure_future(dispatcher.wait_for(1, CMDType.DP_QUERY_NEW))
    try:
        await asyncio.sleep(0)
        if heartbeat_replies:
            await dispatcher.wait_for(
                dispatcher.HEARTBEAT_SEQNO,
                CMDType.HEART_BEAT,
                send=lambda: deliver_heartbeat(dispatcher),
            )
        else:
            with pytest.raises(TimeoutError):
                await dispatcher.wait_for(
                    dispatcher.HEARTBEAT_SEQNO, CMDType.HEART_BEAT, timeout=0
                )
        dispatcher.add_data(device_frame(3.5, CMDType.DP_QUERY_NEW, b"status"))
        assert (await asyncio.wait_for(status_request, timeout=1)).payload == b"status"
    finally:
        dispatcher.abort()
        await asyncio.gather(status_request, return_exceptions=True)


async def deliver_heartbeat(dispatcher):
    dispatcher.add_data(device_frame(3.5, CMDType.HEART_BEAT, b""))


def device_frame(version, cmd, payload, key=KEY):
    """Encode a response from a test device."""
    retcode = 0
    if version < 3.5:
        prefix = Affix.prefix_55aa.value
        payload = struct.pack(MessagesFormat.RETCODE, retcode) + payload
    else:
        prefix = Affix.prefix_6699.value
    return parser.pack_message(
        TuyaMessage(1, cmd, retcode, payload, 0, prefix=prefix),
        hmac_key=key if version >= 3.4 else None,
    )


@pytest.mark.parametrize("version", (3.3, 3.4, 3.5))
def test_dispatch_drops_invalid_integrity_and_suffix(version):
    status = Mock()
    dispatcher = MessageDispatcher("test-device", status, version, KEY)
    dispatcher.session_ready = True
    frame = device_frame(version, CMDType.STATUS, b'{"dps":{"1":true}}')
    bad_integrity = frame[:-5] + bytes([frame[-5] ^ 1]) + frame[-4:]
    bad_suffix = frame[:-1] + b"\x00"
    frame_key = KEY if version >= 3.4 else None
    for invalid in (bad_integrity, bad_suffix):
        with pytest.raises(parser.DecodeError):
            parser.unpack_message(invalid, hmac_key=frame_key)

    dispatcher.add_data(bad_integrity + bad_suffix + frame[:7])
    status.assert_not_called()
    dispatcher.add_data(frame[7:] + frame[:2])
    dispatcher.add_data(frame[2:])
    assert [call.args[0].payload for call in status.call_args_list] == [
        b'{"dps":{"1":true}}',
        b'{"dps":{"1":true}}',
    ]


@pytest.mark.parametrize(("version", "other_version"), ((3.4, 3.5), (3.5, 3.4)))
def test_dispatch_requires_protocol_frame_format(version, other_version):
    status = Mock()
    dispatcher = MessageDispatcher("test-device", status, version, KEY)
    dispatcher.session_ready = True
    dispatcher.add_data(device_frame(other_version, CMDType.STATUS, b"test status"))
    status.assert_not_called()


@pytest.mark.parametrize(
    ("version", "mode"),
    [
        (3.4, "success"),
        (3.5, "success"),
        (3.4, "bad_challenge"),
        (3.5, "bad_challenge"),
        (3.5, "finish_failed"),
        (3.5, "disconnected"),
    ],
)
async def test_session_negotiation(version, mode, caplog):
    with caplog.at_level(logging.DEBUG):
        listener = EmptyListener()
        protocol = TuyaProtocol("test-device", KEY.decode(), version, True, listener)
        transport = Mock()
        transport.is_closing.return_value = False
        protocol.connection_made(transport)
        seen = {}
        cipher = AESCipher(KEY)
        status = Mock()
        protocol.dispatcher.callback_status_update = status
        protocol.data_received(device_frame(version, CMDType.STATUS, b"test status"))
        status.assert_not_called()

        def write_to_test_device(frame):
            message = parser.unpack_message(frame, hmac_key=KEY, no_retcode=True)
            payload = message.payload
            if version == 3.4:
                payload = cipher.decrypt(payload, use_base64=False, decode_text=False)
            seen[message.cmd] = payload
            if message.cmd == CMDType.SESS_KEY_NEG_START:
                challenge_mac = hmac.digest(KEY, payload, sha256)
                if mode == "bad_challenge":
                    challenge_mac = b"\x00" * len(challenge_mac)
                response = REMOTE_NONCE + challenge_mac
                if version == 3.4:
                    response = cipher.encrypt(response, use_base64=False)
                protocol.data_received(
                    device_frame(version, CMDType.SESS_KEY_NEG_RESP, response)
                )
            elif mode == "finish_failed":
                raise ConnectionAbortedError("test device disconnected")
            elif mode == "disconnected":
                protocol.connection_lost(None)

        transport.write.side_effect = write_to_test_device
        with patch.object(
            protocol.dispatcher, "wait_for", wraps=protocol.dispatcher.wait_for
        ) as wait_for:
            results = await asyncio.gather(
                protocol._negotiate_session_key(), protocol._negotiate_session_key()
            )
            wait_for.assert_awaited_once()
            assert wait_for.await_args.kwargs["timeout"] == 10

    if mode == "success":
        assert results == [True, True]
        assert protocol.dispatcher.session_ready
        assert transport.write.call_count == 2
        client_nonce = seen[CMDType.SESS_KEY_NEG_START]
        assert len(client_nonce) == 16
        assert seen[CMDType.SESS_KEY_NEG_FINISH] == hmac.digest(
            KEY, REMOTE_NONCE, sha256
        )
        seed = bytes(
            client ^ remote for client, remote in zip(client_nonce, REMOTE_NONCE)
        )
        if version == 3.4:
            expected_key = cipher.encrypt(seed, use_base64=False, pad=False)
        else:
            expected_key = cipher.encrypt(
                seed, use_base64=False, pad=False, iv=client_nonce[:12]
            )[12:28]
        assert protocol.local_key == protocol.dispatcher.local_key == expected_key
        assert repr(expected_key) not in caplog.text
        protocol.data_received(device_frame(version, CMDType.STATUS, b"test status"))
        status.assert_not_called()
        protocol.data_received(
            device_frame(version, CMDType.STATUS, b"test status", key=expected_key)
        )
        status.assert_called_once()
    else:
        assert results == [False, False]
        assert not protocol.dispatcher.session_ready
        assert protocol.local_key == protocol.dispatcher.local_key == KEY
        if mode == "bad_challenge":
            assert CMDType.SESS_KEY_NEG_FINISH not in seen
        transport.close.assert_called_once()


def test_gcm_frames_use_fresh_nonces_in_debug(caplog):
    with caplog.at_level(logging.DEBUG):
        first = device_frame(3.5, CMDType.STATUS, b"test status")
        second = device_frame(3.5, CMDType.STATUS, b"test status")
    first_message = parser.unpack_message(first, hmac_key=KEY)
    second_message = parser.unpack_message(second, hmac_key=KEY)
    assert len(first_message.iv) == len(second_message.iv) == 12
    assert first_message.iv != second_message.iv
