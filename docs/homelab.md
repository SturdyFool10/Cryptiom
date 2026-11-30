# Running the realm and the guild server yourself (homelab)

Cryptiom has two kinds of server and you can run both. The **realm** (Identity Server) holds accounts and direct
messages. The **guild server** holds servers and chat. They can be:

1. **One process** on one machine, the simplest.
2. **Two processes on one machine**, if you want to restart or upgrade one without the other.
3. **Two machines on the same network**, for example the realm on a small always-on box and the guild server on the
   bigger one.

Whichever you pick, the people using it need nothing different: the app takes one link for the account and one for the
server (or a single share link for both).

## 1. One process

`cryptiom-all-in-one docs/examples/home-lan.toml`. It runs the realm, the guild server and the voice relay, and the guild
server already trusts the realm it runs with. For access from the home network and from outside, see `lan-hosting.md`.

## 2 and 3. Separate processes

Start the realm first or last, it does not matter.

1. Run the realm: `cryptiom-identity-server identity.toml` (its own `data_dir`, its own ports).
2. It writes **`guild-server.toml`** into its data directory and prints the same realm link. That file is a ready guild
   server config: `policy = "open"` (every realm is welcome except the ones you list in `denied`, by realm address) and one line,
   `realm_links = ["cryptiom://server/..."]`, which is the realm's link. The link carries the realm's addresses, key
   and certificate, so **nothing else is copied**.
3. Copy that file to wherever the guild server will run (the same machine is fine) and change the two marked values: a
   separate `data_dir`, and `tls.hosts`, the names people use to reach the guild server (local first, then public).
4. Run `cryptiom-guild-server guild-server.toml`.

The guild server keeps trying to reach the realm every five seconds until it answers, so the two can start in any order
and survive a restart of either. A second realm you want known from the start is another entry in `realm_links`; any
other realm is learned when one of its people first logs in, unless you list it in `denied`.

On the same machine, give the two servers different ports (7442 and 7443 by default) and different data directories.
On a network, make sure the guild server can reach the realm's port, and put the realm's local address first in its
`tls.hosts` so the link lists it first. The guild server uses the first address of the link that answers, and accepts
realms on private networks automatically when its own `tls.hosts` are local ones.

## Voice

The voice relay is a third process (or runs inside the all-in-one one). The guild server's `relay.toml` is generated the
same way; see `getting-started.md`. `deploy/standalone-check.sh` starts all three as separate processes and runs a
complete test through them, including a voice call.
