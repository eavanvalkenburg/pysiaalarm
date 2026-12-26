"""Tests for messages with the CRC as 2 binary bytes, as sent by Lupusec."""

import asyncio
import socket

import pytest

from pysiaalarm import CommunicationsProtocol, SIAAccount, SIAClient
from pysiaalarm.aio import SIAClient as SIAClientA
from pysiaalarm.const import COUNTER_CRC, COUNTER_EVENTS, COUNTER_FORMAT, COUNTER_VALID
from pysiaalarm.event import NAKEvent
from pysiaalarm.utils import ResponseType, has_binary_crc

from tests.test_utils import ACCOUNT, HOST, KEY, crc_calc, create_test_line

both_formats = pytest.mark.parametrize("binary", [True, False], ids=["binary", "hex"])
both_keys = pytest.mark.parametrize("key", [None, KEY], ids=["plain", "encrypted"])
both_types = pytest.mark.parametrize("msg_type", ["SIA-DCS", "ADM-CID"])


def frame(line, binary):
    """Create the raw message from a test line, with a binary or hex CRC."""
    crc = bytes.fromhex(line[:4]) if binary else line[:4].encode()
    return b"\n" + crc + line[4:].encode() + b"\r"


def create_message(binary, key=None, msg_type="SIA-DCS", code="WA", **kwargs):
    """Create a raw message."""
    return frame(
        create_test_line(ACCOUNT, key, code, msg_type=msg_type, **kwargs), binary
    )


def create_message_with_crc_byte(index, value):
    """Create a message where the given byte of the binary CRC has the given value."""
    for seq in range(10000):
        message = create_message(True, seq=f"{seq:04d}")
        if message[1 + index] == value:
            return message
    raise AssertionError("No message found")  # pragma: no cover


def check_response(response, binary, response_type):
    """Check the format, the CRC, the length and the type of a response."""
    assert response[:1] == b"\n"
    assert response[-1:] == b"\r"
    assert has_binary_crc(response) == binary
    crc_size = 2 if binary else 4
    crc = response[1 : 1 + crc_size]
    rest = response[1 + crc_size : -1].decode("ascii")
    assert (crc.hex().upper() if binary else crc.decode("ascii")) == crc_calc(rest[4:])
    assert int(rest[:4], 16) == len(rest[4:])
    assert rest[4:].startswith((f'"{response_type}"', f'"*{response_type}"'))


@pytest.fixture
def parse(unused_tcp_port):
    """Return a function that parses a message with a server that is not started."""

    def _parse(message, key=None):
        client = SIAClient(
            HOST, unused_tcp_port, [SIAAccount(ACCOUNT, key)], lambda _: None
        )
        try:
            return client.sia_server.parse_and_check_event(message), client.counts
        finally:
            client.sia_server.server_close()

    return _parse


@both_formats
@both_keys
@both_types
def test_ack(parse, binary, key, msg_type):
    """Test that a valid message gets a ACK in the same format."""
    event, _ = parse(create_message(binary, key, msg_type), key)
    assert event.code == "WA"
    assert event.response == ResponseType.ACK
    check_response(event.create_response(), binary, "ACK")


@both_formats
@both_keys
def test_duh(parse, binary, key):
    """Test that a unknown code gets a DUH in the same format."""
    event, _ = parse(create_message(binary, key, code="ZX"), key)
    assert event.response == ResponseType.DUH
    check_response(event.create_response(), binary, "DUH")


@both_formats
@both_keys
@both_types
def test_nak_timestamp(parse, binary, key, msg_type):
    """Test that a old message gets a NAK in the same format."""
    event, _ = parse(create_message(binary, key, msg_type, use_fixed_time=True), key)
    assert event.response == ResponseType.NAK
    check_response(event.create_response(), binary, "NAK")


@both_formats
def test_nak_no_account(parse, binary):
    """Test that a encrypted message without a key gets a NAK in the same format."""
    event, _ = parse(create_message(binary, KEY), None)
    assert isinstance(event, NAKEvent)
    check_response(event.create_response(), binary, "NAK")


@both_formats
def test_nak_format(parse, binary):
    """Test that a malformed message gets a NAK in the same format."""
    content = '"UNKNOWN"0001L0#1111[]'
    line = f"{crc_calc(content)}{len(content):04X}{content}"
    event, counts = parse(frame(line, binary))
    assert isinstance(event, NAKEvent)
    assert counts.get(COUNTER_FORMAT) == 1
    check_response(event.create_response(), binary, "NAK")


@both_formats
@both_keys
@both_types
def test_wrong_crc(parse, binary, key, msg_type):
    """Test that a wrong CRC is still rejected."""
    line = create_test_line(ACCOUNT, key, "WA", msg_type=msg_type)
    line = f"{int(line[:4], 16) ^ 1:04X}{line[4:]}"
    event, counts = parse(frame(line, binary), key)
    assert not event.valid_message
    assert event.response is None
    assert event.create_response() == b"\n\r"
    assert counts.get(COUNTER_CRC) == 1


@pytest.mark.parametrize(
    "data", [b"", b"\n", b"\r", b"\n\r", b"\n\x12\x34", b"\n\x12\x340016"]
)
def test_short_data_is_not_binary(data):
    """Test that short data is not seen as a binary CRC."""
    assert not has_binary_crc(data)


@pytest.mark.parametrize(
    "protocol", [CommunicationsProtocol.TCP, CommunicationsProtocol.UDP]
)
@pytest.mark.parametrize("sync", [True, False], ids=["sync", "aio"])
class testSIABinaryCRC:
    """Test the formats with running servers."""

    async def _exchange(self, port, sync, protocol, key, messages):
        """Send the messages to a server, return the responses, events and counts."""
        events = []

        async def async_handler(event):
            events.append(event)

        client = (SIAClient if sync else SIAClientA)(
            HOST,
            port,
            [SIAAccount(ACCOUNT, key)],
            events.append if sync else async_handler,
            protocol=protocol,
        )

        def send():
            is_tcp = protocol == CommunicationsProtocol.TCP
            kind = socket.SOCK_STREAM if is_tcp else socket.SOCK_DGRAM
            responses = []
            with socket.socket(socket.AF_INET, kind) as sock:
                sock.settimeout(2)
                sock.connect((HOST, port))
                for message in messages:
                    sock.sendall(message)
                    responses.append(sock.recv(1024))
            return responses

        if sync:
            client.start(poll_interval=0.01)
        else:
            await client.async_start()
        try:
            responses = await asyncio.to_thread(send)
        finally:
            if sync:
                client.stop()
            else:
                await client.async_stop()
        return responses, events, client.counts

    @both_formats
    @both_keys
    @both_types
    @pytest.mark.asyncio
    async def test_message(
        self, unused_tcp_port, sync, protocol, binary, key, msg_type
    ):
        """Test a message in both formats."""
        message = create_message(binary, key, msg_type)
        responses, events, counts = await self._exchange(
            unused_tcp_port, sync, protocol, key, [message]
        )
        check_response(responses[0], binary, "ACK")
        assert [event.code for event in events] == ["WA"]
        assert counts.get(COUNTER_VALID) == 1

    @pytest.mark.asyncio
    async def test_special_crc_bytes(self, unused_tcp_port, sync, protocol):
        """Test CRC bytes that are a line end, whitespace, zero or non-ascii."""
        messages = [
            create_message_with_crc_byte(index, value)
            for index in (0, 1)
            for value in (0x0A, 0x0D, 0x20, 0x00, 0xFF)
        ]
        responses, events, counts = await self._exchange(
            unused_tcp_port, sync, protocol, None, messages
        )
        for response in responses:
            check_response(response, True, "ACK")
        assert len(events) == len(messages)
        assert counts.get(COUNTER_EVENTS) == len(messages)
        assert counts.get(COUNTER_VALID) == len(messages)

    @pytest.mark.asyncio
    async def test_mixed_formats(self, unused_tcp_port, sync, protocol):
        """Test that the format is determined for each message."""
        formats = [True, False, True]
        responses, events, _ = await self._exchange(
            unused_tcp_port,
            sync,
            protocol,
            None,
            [create_message(binary) for binary in formats],
        )
        for response, binary in zip(responses, formats):
            check_response(response, binary, "ACK")
        assert len(events) == len(formats)
