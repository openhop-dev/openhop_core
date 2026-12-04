"""MeshCore 1.19 text checks: isValidUtf8TextAndPadding and ReplyEchoGuard.

Expected values were produced by compiling the firmware headers
(``companion-v1.19.0``: ``src/helpers/UTF8Helpers.h``, ``ReplyEchoGuard.h``)
and cross-checked against these ports on 80,000 random inputs.
"""

import pytest

from openhop_core.protocol import ReplyEchoGuard, is_valid_utf8_text_and_padding


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"hello",  # no NUL at all is valid
        b"hello\x00\x00\x00",
        "héllo ✓ 😀".encode() + b"\x00\x00",
        b"tab\there\nline\rcr\x00",
        b"del\x7f\x00",  # 0x7F is not a control byte to firmware
        b"hi\x00\x04\x00\x00",  # extended attempt byte >= 4 right after the NUL
        b"hi\x00\xfe",
        b"\x00",
        b"\xed\xa0\x80",  # surrogate: structurally valid, firmware does not refuse it
    ],
)
def test_accepts_what_firmware_accepts(body):
    assert is_valid_utf8_text_and_padding(body) is True


@pytest.mark.parametrize(
    "body",
    [
        b"bell\x07",
        b"esc\x1b[0m",
        b"hi\x00\x03",  # attempt bytes below 4 are not allowed after the NUL
        b"hi\x00\xff",
        b"hi\x00\x00\x05",  # the attempt byte must be the one right after the NUL
        b"hi\x00\x04\x04",
        b"\xc0\x80",  # overlong lead
        b"\xc1\xbf",
        b"\xf5\x80\x80\x80",
        b"\xff",
        b"\x80",  # stray continuation
        b"\xe2\x9c",  # truncated sequence
        b"\xe2\x41\x93",
    ],
)
def test_refuses_what_firmware_refuses(body):
    assert is_valid_utf8_text_and_padding(body) is False


@pytest.mark.parametrize(
    "plain_hex, expected",
    [
        ("0102030408", 3169136687),
        ("0102030408686920746865726500000000", 1199191990),
        ("78563412204f4b202d20636c6f636b20736574", 3615975920),
        ("aabbccdd0c7374617475730004", 4161106909),
    ],
)
def test_echo_hash_matches_firmware(plain_hex, expected):
    plain = bytes.fromhex(plain_hex)
    assert ReplyEchoGuard.hash(ReplyEchoGuard.text_extent(plain)) == expected


def test_echo_guard_refuses_a_reflected_reply_and_ignores_padding():
    guard = ReplyEchoGuard()
    reply = b"\x10\x20\x30\x40\x08OK - clock set"
    guard.note(reply)

    assert guard.matches(reply + b"\x00\x00\x00")  # same bytes after AES padding
    assert not guard.matches(b"\x10\x20\x30\x40\x08OK - clock sex")
    assert not guard.matches(b"\x11\x20\x30\x40\x08OK - clock set")


def test_echo_guard_remembers_only_the_last_sixteen_replies():
    guard = ReplyEchoGuard()
    replies = [i.to_bytes(4, "little") + b"\x08reply" for i in range(17)]
    for reply in replies:
        guard.note(reply)

    assert not guard.matches(replies[0])
    assert all(guard.matches(r) for r in replies[1:])


def test_echo_hash_is_never_zero():
    assert ReplyEchoGuard.hash(b"") != 0
