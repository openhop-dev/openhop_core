# openHop Core

[![Documentation](https://img.shields.io/badge/docs-docs.openhop.dev-blue)](https://docs.openhop.dev/projects/openhop-core/)
[![PyPI](https://img.shields.io/pypi/v/openhop-core)](https://pypi.org/project/openhop-core/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**openHop Core** is a Python reimplementation of [MeshCore](https://github.com/meshcore-dev/meshcore) — a lightweight, portable C++ library for multi-hop packet routing using LoRa radios. Designed for **Raspberry Pi** and similar hardware, openHop Core communicates with LoRa modules over **SPI**.

> openHop Core is under active development. It's compatible with the original MeshCore protocol, but not yet as optimized or elegant as its C++ counterpart.

## Documentation

**Complete documentation is available at [docs.openhop.dev](https://docs.openhop.dev/projects/openhop-core/).**

### Quick Links
- [Node Usage Guide](https://docs.openhop.dev/projects/openhop-core/node-usage/) - Guide for using MeshNode
- [Examples](https://docs.openhop.dev/projects/openhop-core/examples/) - Working code examples
- [API Reference](https://docs.openhop.dev/projects/openhop-core/api-reference/) - Detailed API documentation
- [openHop Frame extensions](docs/openhop-frame-extensions.md) - Companion frames that are openHop-specific, not MeshCore

## Quick Start

### Installation

> **Important**: On modern Python installations (Ubuntu 22.04+, Debian 12+), you may encounter `externally-managed-environment` errors when installing packages system-wide. Create a virtual environment first:
>
> ```bash
> # Create virtual environment
> python3 -m venv openhop_env
>
> # Activate virtual environment
> # On Linux/Mac:
> source openhop_env/bin/activate
> # On Windows:
> openhop_env\Scripts\activate
> ```

```bash
# Install from PyPI
pip install openhop-core

# For hardware support (SX1262 radios)
pip install openhop-core[hardware]

# Install all dependencies
pip install openhop-core[all]
```

### Basic Usage

```python
import asyncio
from openhop_core import MeshNode, LocalIdentity
from openhop_core.hardware.sx1262_wrapper import SX1262Radio

async def main():
    # Create radio (Waveshare HAT example)
    radio = SX1262Radio(
        bus_id=0, cs_pin=21, reset_pin=18,
        busy_pin=20, irq_pin=16, txen_pin=6,
        frequency=869525000, tx_power=22
    )
    radio.begin()

    # Create mesh node
    identity = LocalIdentity()
    node = MeshNode(radio=radio, local_identity=identity)
    await node.start()

    print("Mesh node started!")

asyncio.run(main())
```

For examples, see the [documentation](https://docs.openhop.dev/projects/openhop-core/examples/).

## Hardware Support

### Supported Radios
- **Waveshare SX1262 LoRaWAN/GNSS HAT** - Popular Raspberry Pi LoRa module
- **HackerGadgets uConsole** - All-in-one extension board with LoRa support
- **FrequencyLabs meshadv-mini** - Raspberry Pi hat with E22-900M22S LoRa module

### Requirements
- Raspberry Pi (or compatible SBC)
- SX1262 LoRa module
- SPI interface enabled
- Python 3.10+

### RF Fabric reservations

`token = await stack.fabric.reserve_radio(radio_id, pause_all=False)` fences
mesh RX and TX and drains in-flight sends for that ID on the fabric event loop.
Bound the wait with `asyncio.wait_for`. An explicit, selected or default send
to a paused radio returns `None`; no fallback route is selected. Other IDs keep
operating unless `pause_all=True`. Only one reservation may exist. After verifying
hardware restoration, call `stack.fabric.return_radio(token, radio)` with the
original or replacement endpoint. Keep the reservation if recovery is uncertain.
The caller must manage exclusive physical access, credentials and deadlines.

### Experimental USB and TCP modem GFSK leases

Use a configured `USBLoRaRadio` or `TCPLoRaRadio` with the matching modem
firmware. Its owner must suspend mesh traffic and competing radio controls
first. `await radio.open_gfsk_rx()` is receive-only. For duplex-capable
modems, `await radio.open_gfsk_duplex()` explicitly requests TX/RX.
Both methods accept `preset=1` (433.175 MHz), `preset=2` (864.100 MHz) or
`preset=3` (915.000 MHz, default). Match the bootloader and RF hardware.
Capability flags do not list bands. Older firmware may reject presets 1 and 2;
the driver never switches bands automatically.
Check local RF rules before enabling TX. The driver uses the existing reader;
never open a second connection to the same modem. TCP duplex requires a token.
USB uses the configured serial handle and no TCP token. After disconnect,
release and reacquire rather than reusing a session on a new connection.
Native SX1262 SPI and CH341 bridges are not serial modems.

```python
session = await radio.open_gfsk_rx()
try:
    sample = await session.receive(0.2)  # None or (bytes, RSSI in dBm)
finally:
    await session.close()  # check the restored LoRa configuration
```

A duplex session also accepts `await session.transmit(packet, tag=1)` for 1–255
opaque bytes. Increase the tag on every attempt (1–65535, no wrap). A result
has `tag`, `status` (0 = local TX and RX rearm, **not** a remote ACK) and
`rearm_us` (possibly `None`). Busy statuses 3/14 are not retried. Release on
4/16, an exception or uncertain completion. Drain the 32-event RX FIFO promptly.
RX/TX calls renew the device TTL after 10 s; inactivity for 30 s expires it.
Core does not perform target discovery, parse firmware or retry packets.

## What is MeshCore?

MeshCore enables **long-range, decentralized communication** using **multi-hop packet routing**. Devices (nodes) forward packets through neighboring nodes to reach distant ones — no central infrastructure required.

It occupies a middle ground between:

| Project | Focus |
|---------|-------|
| [Meshtastic](https://meshtastic.org/) | Casual LoRa messaging |
| [Reticulum](https://reticulum.network/) | Full encrypted networking stack |

### Use Cases
- Off-grid and emergency communication
- Tactical or field mesh deployments
- IoT mesh networks
- Remote monitoring systems

## Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Application   │    │   MeshNode      │    │   Hardware      │
│                 │    │                 │    │                 │
│ • Text Messages │◄──►│ • Packet Routing│◄──►│ • SX1262 Radio  │
│ • Advertisements│    │ • Identity Mgmt │    │ • SPI Interface │
│ • Telemetry     │    │ • Event Service │    │ • GPIO Control  │
│ • Group Channels│    │ • Repeater Mgmt │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

## Security

- **Ed25519/X25519 cryptographic identities**
- **End-to-end encryption** for messages
- **CRC validation** for data integrity
- **Secure key exchange** protocols

## Project Structure

```
openHop Core/
├── src/openhop_core/          # Main package
│   ├── hardware/           # Radio hardware interfaces
│   ├── node/               # MeshNode implementation
│   ├── protocol/           # Packet protocols
│   └── events/             # Event handling
├── examples/               # Working examples
│   ├── common.py           # Shared utilities
│   ├── send_flood_advert.py
│   ├── send_direct_advert.py
│   └── ...
├── .github/workflows/      # GitHub Actions
│   └── publish-pypi.yml    # Package test and publication pipeline
└── tests/                  # Unit tests
```

## Contributing

Contributions are welcome! Please see our [contributing guide](https://docs.openhop.dev/projects/openhop-core/development/) for details.

### Development Setup

```bash
# Clone the repository
git clone https://github.com/openhop-dev/openhop_core.git
cd openhop_core

# Install development dependencies
pip install -e .[dev]
```

Install the Git checks with `pre-commit install`. On the `dev` branch, the
version hook increments `.devN` in `pyproject.toml`, `src/openhop_core/__init__.py`
and `tests/test_basic.py` when a commit has staged changes. Review and stage
those three files, then retry the commit; retries keep the same version. A
manual version bump is preserved. Other branches are unchanged. This runs on
local commits; GitHub merges do not run local Git hooks.




## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- Original [MeshCore](https://github.com/meshcore-dev/meshcore) C++ implementation
- Waveshare and HackerGadgets for hardware support

## Support

- [Documentation](https://docs.openhop.dev/projects/openhop-core/)
- [Issues](https://github.com/openhop-dev/openhop_core/issues)
- [Discussions](https://github.com/openhop-dev/openhop_core/discussions)
- [pyMC Discord](https://discord.gg/3s8MMaSTzq)
- [Meshcore Discord](https://meshcore.gg/)

---

*Built with ❤️ for mesh networking enthusiasts*</content>
