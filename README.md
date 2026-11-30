# Cryptiom

An end-to-end encrypted, Discord-style chat system: a native client, a realm (account) server and guild servers, all in one Rust workspace.

* `shared/crates/` – the protocol: wire format (deterministic CBOR), keys, signed guild state, messaging, voice.
* `backend/` – the realm and guild servers, storage adapters, and the voice relay.
* `frontend/` – the native client (SturdyEngine UI), its client library and its tests.
* `docs/` – how it works, setup, and the architecture notes. Start with [`docs/getting-started.md`](docs/getting-started.md).
* `deploy/` – scripts for running a test realm, the client, and the standalone-server check.

## Building

You need a recent stable Rust toolchain. The UI engine (SturdyEngine) is fetched by Cargo from its git repository at a pinned commit and compiles its C++ with CMake, so a C++ compiler and CMake must be installed; the first build of the client takes a long time.

```sh
cargo build --release -p cryptiom-app      # the client
cargo test --workspace                      # everything
```

`target/` can grow very large; set `CARGO_TARGET_DIR` to a disk with room.

## Licence

Cryptiom is licensed under the [GNU General Public License, version 3](LICENSE) (GPL-3.0-only).

Things that are not part of it keep their own licences:

* Tabler Icons (MIT): `shared/crates/icons/LICENSE-TABLER.txt`.
* Maple Mono and Noto Emoji (their own font licences): `frontend/ui/assets/fonts/`.
* The optional on-device picture check downloads two models the first time it is used; they are not in this repository. NudeNet (body parts) is AGPL-3.0 and `image-safety-classifier-xs` (gore) is MIT, with an Apache-2.0 base. See `docs/backend-architecture.md` item 77.

GPLv3 section 13 lets a GPLv3 program be combined with AGPLv3 software. This is not legal advice; if the licensing of the downloaded models matters for how you distribute a build, check it with someone qualified.
