"""Semtech SX1261/2 section 15.1: modulation register state before SetTx."""

import pytest

from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x


@pytest.fixture
def chip():
    radio = SX126x()
    registers = {0x0889: 0xAD}
    transmitted = []

    def write_register(address, data, length):
        assert length == len(data)
        for offset, value in enumerate(data):
            registers[address + offset] = value

    def write_command(opcode, data, length):
        if opcode == 0x83:
            transmitted.append(registers[0x0889])

    radio.readRegister = lambda address, length: tuple(
        registers[address + offset] for offset in range(length)
    )
    radio.writeRegister = write_register
    radio._readBytes = lambda opcode, length: (0, SX126x.LORA_MODEM)
    radio._writeBytes = write_command
    return radio, registers, transmitted


@pytest.mark.parametrize(
    "bandwidth,initial,expected",
    [
        (500000, 0xAD, 0xA9),
        (250000, 0xA9, 0xAD),
        (62500, 0xA9, 0xAD),
        (375000, 0xAD, 0xA9),  # Rounded to 500 kHz by setLoRaModulation.
        (374999, 0xA9, 0xAD),  # Rounded to 250 kHz.
    ],
)
def test_set_tx_applies_bw500_workaround_before_transmitting(chip, bandwidth, initial, expected):
    radio, registers, transmitted = chip
    registers[0x0889] = initial
    radio.setLoRaModulation(12, bandwidth, 6)

    radio.setTx(12345)

    assert transmitted == [expected]


def test_bandwidth_change_restores_normal_modulation_before_next_tx(chip):
    radio, _, transmitted = chip
    radio.setLoRaModulation(12, 500000, 6)
    radio.setTx(12345)
    radio.setLoRaModulation(8, 62500, 8)
    radio.setTx(12345)

    assert transmitted == [0xA9, 0xAD]


def test_fsk_sets_modulation_bit_even_after_bw500_lora(chip):
    radio, registers, transmitted = chip
    registers[0x0889] = 0xA9
    radio._bw = 500000
    radio._readBytes = lambda opcode, length: (0, SX126x.FSK_MODEM)

    radio.setTx(12345)

    assert transmitted == [0xAD]
