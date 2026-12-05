"""Text payload checks added in MeshCore 1.19.

``is_valid_utf8_text_and_padding`` ports ``mesh::isValidUtf8TextAndPadding``
(``src/helpers/UTF8Helpers.h``) and ``ReplyEchoGuard`` ports
``src/helpers/ReplyEchoGuard.h``. Both are byte-exact on purpose: a node that is
stricter or looser than firmware about which text it accepts would ACK messages
firmware drops, or the reverse.
"""

from typing import List

__all__ = ["is_valid_utf8_text_and_padding", "ReplyEchoGuard"]


def _is_continuation(byte: int) -> bool:
    return (byte & 0xC0) == 0x80


def is_valid_utf8_text_and_padding(data: bytes) -> bool:
    """Return whether a decrypted text body is acceptable to firmware.

    ``data`` is the text region of a TXT_MSG plaintext (after the 5-byte
    timestamp/flags header, or after 9 bytes for signed text), including the
    AES zero padding. Rules, exactly as firmware applies them:

    - Before the first NUL: well-formed UTF-8 by lead/continuation structure
      only (lead bytes 0x00-0x7F, 0xC2-0xDF, 0xE0-0xEF, 0xF0-0xF4; no overlong
      or surrogate check beyond that). Control bytes below 0x20 are refused
      except TAB, LF and CR; 0x7F is allowed. A body with no NUL is valid.
    - After the first NUL: only zero bytes, except that the byte immediately
      after the NUL may be an "extended attempt" counter (>= 4 and != 0xFF).
    """
    offset = 0
    length = len(data)
    seen_null = False
    null_pos = 0
    while offset < length:
        first = data[offset]
        if seen_null:
            if first == 0:
                offset += 1
            elif offset == null_pos + 1 and first >= 4 and first != 0xFF:
                offset += 1
            else:
                return False
            continue
        if first == 0:
            seen_null = True
            null_pos = offset
            offset += 1
            continue
        if first < 0x20 and first not in (0x09, 0x0A, 0x0D):
            return False
        if first <= 0x7F:
            seq_len = 1
        elif 0xC2 <= first <= 0xDF:
            seq_len = 2
        elif 0xE0 <= first <= 0xEF:
            seq_len = 3
        elif 0xF0 <= first <= 0xF4:
            seq_len = 4
        else:
            return False
        if offset + seq_len > length:
            return False
        for i in range(1, seq_len):
            if not _is_continuation(data[offset + i]):
                return False
        offset += seq_len
    return True


class ReplyEchoGuard:
    """Remember recent CLI reply plaintexts so they cannot come back as commands.

    A server's CLI reply and an admin's command share one shared secret and
    differ only in the swapped hash bytes, so a reply captured off the air can
    be re-addressed to the server as a command. Firmware keeps a 32-bit FNV-1a
    hash of each of the last 16 replies (timestamp, flags byte and text, up to
    but excluding the first NUL) and refuses an incoming text whose same bytes
    match.
    """

    SLOTS = 16
    _FNV_OFFSET = 2166136261
    _FNV_PRIME = 16777619

    def __init__(self) -> None:
        self._hash: List[int] = [0] * self.SLOTS
        self._next = 0

    @classmethod
    def hash(cls, data: bytes) -> int:
        """FNV-1a over ``data``, never zero (zero marks an empty slot)."""
        h = cls._FNV_OFFSET
        for byte in data:
            h = ((h ^ byte) * cls._FNV_PRIME) & 0xFFFFFFFF
        return h or 1

    @staticmethod
    def text_extent(plain: bytes) -> bytes:
        """The bytes firmware hashes: 5 header bytes plus text up to the first NUL."""
        nul = plain.find(b"\x00", 5)
        return bytes(plain if nul < 0 else plain[:nul])

    def note(self, plain: bytes) -> None:
        """Record a reply plaintext (header + text) before it is sent."""
        self._hash[self._next] = self.hash(self.text_extent(plain))
        self._next = (self._next + 1) % self.SLOTS

    def matches(self, plain: bytes) -> bool:
        """Whether an incoming text plaintext equals one of our recent replies."""
        h = self.hash(self.text_extent(plain))
        return h in self._hash
