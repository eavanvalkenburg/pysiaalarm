"""Helpers for alarm systems that send the CRC as 2 binary bytes.

The usual format is: \\n <4 hex chars CRC> <4 hex chars length> "...\\r
Some systems (e.g. Lupusec) use: \\n <2 bytes CRC> <4 hex chars length> "...\\r
"""

from __future__ import annotations


def has_binary_crc(data: bytes) -> bool:
    """Check on the raw bytes if a message has a binary CRC.

    This cannot match a message with a hex CRC, because that has a hex character
    of the length at index 7.
    """
    return data[:1] == b"\n" and data[3:4] == b"0" and data[7:8] == b'"'


def binary_crc_to_hex(data: bytes) -> bytes:
    """Replace the binary CRC of a message with 4 hex characters."""
    return data[:1] + data[1:3].hex().upper().encode("ascii") + data[3:]


def hex_crc_to_binary(data: bytes) -> bytes:
    """Replace the 4 hex characters CRC of a message with 2 binary bytes."""
    return data[:1] + bytes.fromhex(data[1:5].decode("ascii")) + data[5:]
