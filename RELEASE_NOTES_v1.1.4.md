## What's Changed

* Fix SX1262 RX IRQ race and TX busy state by @rightup in https://github.com/openhop-dev/openhop_core/pull/145
* feat(companion): per-message flood scope override for channel messages by @agessaman in https://github.com/openhop-dev/openhop_core/pull/146
* feat(hardware): measure_rssi_dwell for spectrum sweeps on the SX1262 by @Treehouse-00 in https://github.com/openhop-dev/openhop_core/pull/148
* fix(companion): serialize NODE_DISCOVERED advert processing by @agessaman in https://github.com/openhop-dev/openhop_core/pull/157
* feat(companion): v14 companion CLI, remote CLI and reboot by @agessaman in https://github.com/openhop-dev/openhop_core/pull/158
* fix(kiss): stop implicit DTR resets and bind serial workers to their handle by @agessaman in https://github.com/openhop-dev/openhop_core/pull/160
* login_server: do not log the decrypted login plaintext and the password by @makrohard in https://github.com/openhop-dev/openhop_core/pull/159
* fix(companion): report cached noise floor in radio stats by @makrohard in https://github.com/openhop-dev/openhop_core/pull/133
* fix(companion): handle frames over MAX_FRAME_SIZE like firmware by @TeTeHacko in https://github.com/openhop-dev/openhop_core/pull/147
* fix(companion): size the write queue for a raised contact limit by @Treehouse-00 in https://github.com/openhop-dev/openhop_core/pull/163
* Align OpenHop Core’s companion behavior with MeshCore 1.18. by @agessaman in https://github.com/openhop-dev/openhop_core/pull/165
* Regenerate client-repeat ACK sequences by @agessaman in https://github.com/openhop-dev/openhop_core/pull/166
* fix(companion): move a contact's lastmod when its path is learned by @Treehouse-00 in https://github.com/openhop-dev/openhop_core/pull/171
* fix(return-path): never re-teach over a copy delivered in-process by @TeTeHacko in https://github.com/openhop-dev/openhop_core/pull/162
* Retain the destination public key on addressed packets by @TeTeHacko in https://github.com/openhop-dev/openhop_core/pull/129
* fix(companion): send a channel message under its own slot's secret by @Treehouse-00 in https://github.com/openhop-dev/openhop_core/pull/168
* feat(companion): report each message a companion sends by @Treehouse-00 in https://github.com/openhop-dev/openhop_core/pull/167
* feat(hardware): AGC reset interval and FEM gain control for KISS and openHop modems by @agessaman in https://github.com/openhop-dev/openhop_core/pull/153
* fix(kiss): stop a modem that isn't reading from hanging the repeater by @agessaman in https://github.com/openhop-dev/openhop_core/pull/173
* feat(companion): report the sent packet's hash by @Treehouse-00 in https://github.com/openhop-dev/openhop_core/pull/174
* fix(ch341): service latched IRQs when USB polling misses an edge by @rightup in https://github.com/openhop-dev/openhop_core/pull/188
* Fix: companion timing, modem power reporting and dev version bumps by @rightup in https://github.com/openhop-dev/openhop_core/pull/189

## New Contributors

* @TeTeHacko made their first contribution in https://github.com/openhop-dev/openhop_core/pull/147

**Full Changelog**: https://github.com/openhop-dev/openhop_core/compare/v1.1.3...v1.1.4
