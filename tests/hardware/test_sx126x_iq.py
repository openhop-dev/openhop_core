"""Semtech SX1261/2 section 15.4: IQ workaround through packet configuration."""

from unittest.mock import Mock

import pytest

from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x


@pytest.fixture
def chip():
    radio = SX126x()
    registers = {0x0736: 0xA0}
    radio.readRegister = Mock(side_effect=lambda address, length: (registers[address],))

    def write_register(address, data, length):
        assert length == len(data) == 1
        registers[address] = data[0]

    radio.writeRegister = Mock(side_effect=write_register)
    radio._writeBytes = Mock()
    return radio, registers


@pytest.mark.parametrize("invert_iq", [False, True], ids=["standard", "inverted"])
@pytest.mark.parametrize(
    "initial,standard,inverted",
    [(0x00, 0x04, 0x00), (0xFF, 0xFF, 0xFB), (0x0D, 0x0D, 0x09), (0xA0, 0xA4, 0xA0)],
)
def test_packet_iq_workaround_matches_semtech(chip, invert_iq, initial, standard, inverted):
    radio, registers = chip
    registers[0x0736] = initial

    radio.setLoRaPacket(radio.HEADER_EXPLICIT, 32, 64, True, invert_iq)

    expected = inverted if invert_iq else standard
    radio.readRegister.assert_called_once_with(0x0736, 1)
    radio.writeRegister.assert_called_once_with(0x0736, (expected,), 1)
    radio._writeBytes.assert_called_once_with(
        0x8C, (0, 32, radio.HEADER_EXPLICIT, 64, radio.CRC_ON, int(invert_iq), 0, 0, 0), 9
    )


def test_switching_iq_modes_restores_workaround_without_changing_other_bits(chip):
    radio, registers = chip
    values = []

    for invert_iq in (False, True, False):
        radio.setLoRaPacket(radio.HEADER_EXPLICIT, 32, 64, True, invert_iq)
        values.append(registers[0x0736])

    assert values == [0xA4, 0xA0, 0xA4]
