# How Cryptiom works

This is the operating model: who runs what, how a person gets from nothing to chatting, and what each piece can and
cannot see. It describes what is built and tested today. Where something is a decision still to make, it says so.

## The pieces

| Piece | Binary | What it is for | What it can see |
|---|---|---|---|
| **Identity Server** (a *realm*) | `identity-server` | Holds accounts: usernames, public keys, sign-in credentials, recovery material, direct-message mailboxes. Signs "this device belongs to this account" statements. | Usernames, public keys, when someone signs in, DM ciphertext and who it is addressed to. Never message contents, never private keys. It cannot add a device to an account or reset anyone's credentials. |
| **Guild Server** | `guild-server` | Hosts communities (guilds): the signed guild log, channels' ciphertext, files' ciphertext, who is in a voice call. | Ciphertext, who is in which guild and channel, message sizes and timing, guild/channel/role *names* (not yet encrypted). Never message or file contents. It cannot invent members or permissions: every client checks the signed log. |
| **Voice relay** | `voice-relay` | Forwards encrypted call audio between participants so nobody learns anyone's IP address. | Who is in a call (by slot number), packet sizes and timing. Never audio. |
| **Client** | `cryptiom-app` | Does all encryption and decryption, holds all private keys and your message history. | Everything you can read. |

`all-in-one` runs identity, guild and relay in one process for a homelab or a friends' server. Nothing about the
protocol changes between that and the split deployment: a Guild Server never trusts an Identity Server it has not been
told about, and clients pin every server they talk to.

## Trust: how a client knows it is talking to the right server

There are no public certificate authorities. Each server has an **installation key**, and creates a private CA from it.
A client is given an **enrollment link** (`cryptiom://server/...`) holding the server's address, its public key and its CA
certificate, and from then on it connects *only* to that server, with TLS 1.3 and a signature that ties the connection to
that key. A server that is not the one you added is refused before anything is sent. The server prints its links when it
starts.

A guild invite is a **share link** (`cryptiom://share/...`): the invite, the guild server's enrollment and the inviter's home
Identity Server. Whoever pastes it can create an account on that home server and join the community in one step, with no
admin online.

## Getting from nothing to chatting

1. **Someone runs a server** (see "Running one" below) and gets its links.
2. **A first person** pastes the server link into the app, picks a username and a passphrase, and follows the server's
   registration rules, which the app reads and follows itself:
   * *invite-only* (default for small servers): the administrator gives a registration code;
   * *open*: the app does a few seconds of proof-of-work, no code;
   * *approval*: the app registers, then the person waits until an administrator approves (`admin identity approve ...`),
     and signs in with the same passphrase afterwards.
3. **Recovery codes** are shown once. They are the only way back in if every device is lost. Nobody, including the
   administrator, can reset an account.
4. **They create a server** (pasting the guild server's link) and press **Invite**.
5. **Everyone else** pastes that one share link into a fresh app: account and membership are created together.
   An existing account uses *+ > Join with an invite*.

## What is stored where

* **Your device** keeps one encrypted profile file: identity secrets, the key state of every channel you are in, and your
  message history in readable form. A message's key is used once, so history cannot be re-derived: if the profile is
  lost, the history is lost. (Multi-device sync and history sharing are the planned fix; neither exists yet.)
* **The identity server** keeps accounts, public key logs, credentials, DM mailboxes, backups it is told to make.
* **The guild server** keeps the guild log, ciphertext of messages and files, voice presence.

Messages are encrypted on the sender's device for the channel's current epoch. Joining a channel needs an admission
that is checkable by everyone; removing someone rotates every channel's keys first and only then cuts their access, and
their device destroys everything it held.

## Running one

* **Friends and homelab:** one machine, `all-in-one`, `docs/examples/dev.toml` as the starting point (set `tls.hosts` to the
  name or IP people will use, listen on `0.0.0.0`, open the TCP and UDP ports).
* **Split deployment:** run `identity-server` first. It writes `guild-server.toml` (a complete guild config that trusts
  exactly that realm) and `root.der`. Copy both to the guild host, adjust the marked values, run `guild-server`. The guild
  server writes `relay.toml`; copy it to the relay host and run `voice-relay`, then add the `[guild.media_relay]` block with
  the relay's `relay.pub`. `deploy/standalone-check.sh` does all of this on one machine with three separate processes and
  runs a real chat and voice call through them, so it is also the test that the standalone deployment works.
* **Admin:** a local socket (`admin ...`) creates registration codes, approves registrations, suspends accounts and makes
  encrypted backups; there is deliberately no command that resets credentials.

## Decisions made (owner answers that shape how it functions)

1. **Guilds are shared across realms, and a guild lists the realms it refuses, not the ones it accepts.** The default
   policy (`realms = { policy = "open", denied = ["chat.example.com:7443", ...] }`) accepts every realm except the denied ones. A
   person's client introduces its home realm the first time it logs in to a guild that does not know it; the guild
   connects to that realm over pinned TLS, checks that the address the realm names itself by matches its realm id, checks the deny list, and remembers the
   address and key as a pair (a different key claiming an address already learned is refused, so the first realm a guild
   sees at an address is the one it keeps), and remembers it. To stop a stranger using the guild to
   probe its network, introductions to private, loopback and link-local addresses are refused unless
   `allow_private_addresses = true` (for a LAN), there is no limit on how many realms a guild learns (a realm costs a few hundred bytes of memory), and only a few
   introductions run at once. A stricter `policy = "allowlist"` still exists. Members check each other's keys themselves: the guild
   serves each member's key log from their realm, and the client verifies the realm's signed binding.
   **Direct messages across realms work in the app** for people you can see in a server: pick them from the member
   list. Their keys come through a server you are both reachable from, and the two accounts' Identity Servers must be
   connected to each other (`[[identity.peers]]`, a server-operator step; without it the app says so). A message from
   someone on a realm none of your servers knows cannot be checked and is discarded with a notice.
2. **Discovery is a long-term item, with no hosted list.** Nobody hosts a public directory, so Discover says so
   honestly. Communities are joined by link. A directory would need operators to publish an opt-in listing.
3. **Presence exists, and the client declares it.** A client tells each guild it is online, idle or do not disturb; the
   server infers nothing from activity. The server holds it in memory only, for members only, and it expires 90 seconds
   after the last refresh (clients refresh every 15 s), so a closed app drops offline. Invisible declares nothing. The
   server can read these statuses (they are not encrypted), the same as it can read guild structure.
4. **Invites are tweakable like Discord's.** Each invite has its own expiry (30 minutes to 30 days, or never) and use
   limit (1 to 100, or none). A never-expiring, unlimited link is the permanent link. Anyone with permission can make
   several, see the working ones in a list, and revoke them (the maker, or someone who manages the guild). This device
   remembers the links it made, since the secret exists only in the link; invites made on another device are listed
   without a link. Invites that need approval exist in the protocol but the app has no approval step, so it does not
   offer them.
5. **Names stay plaintext.** Server, channel and role names are visible to the operator by decision: they are not very
   incriminating and encrypting them adds overhead.

## Decisions still open

1. **Public certificates.** Enrollment links with a private CA suit friends and small communities. A large public
   service would want ordinary domain certificates so a first connection does not need the link.

## What is not built yet (so nobody is surprised)

Multiple devices per account, history for new members, push notifications (the app polls every 1.5 s), search of old
messages, video and screen share, friends list, per-channel permission editing, bots and webhooks, large (sharded)
channels, and the independent security review. See `docs/rfc-compliance.md`.

## Who can read a channel

Above every server channel the app shows a line such as "End-to-end encrypted for 3 people on 4 devices". Click it
to see each person and how many of their devices hold the channel's keys.

The numbers come from the channel's own key group on your device, not from anything the server says. Every device
certificate in the group is checked against its owner's signed key log, then compared with who should be able to
read the channel (guild members allowed to view it). If a person who should not be there, or a device that matches
no one, holds the keys, the bar turns red and says someone may be listening in. A member who just joined and is
not keyed in yet is shown as waiting, which is normal for a moment.

You are the judge of whether the count is what you expect: if you know four people are in a room and it says
five, treat the room as compromised. Direct messages have no group to count; they are encrypted to the devices of
the one person you write to.

## Safety numbers

Open a direct message and press **Safety number**. You see 12 groups of 5 digits. The other person sees the same
number on their screen. Compare them somewhere that is not this app: in person, on a phone call, on another
trusted channel. If they match, press **It matches**, and the conversation shows **Verified**.

The number is built from the first event of each account's signed key log, which never changes, so adding or
removing devices and rotating keys do not alter it. If it ever differs from the one you verified, you are no longer
talking to the account you checked (a different account, or someone placed between you), and the conversation
shows **NUMBER CHANGED**. Your confirmations are kept only in your own encrypted profile; the server never sees them.
Safety numbers are for direct messages so far; the member list does not offer them yet.


## Realm addresses and account ids

A realm is named by one address its operator chooses (`realm_address` in the identity section: a DNS name is best,
for example `chat.example.com:7443`). It may be reachable at many other addresses (a LAN address, a public one); only
this one is its identity. It is hashed into every account's id and cannot change once the realm has accounts.

An account is a unique 64-bit number the realm picks at random, written in full as `12345678901234567890@chat.example.com:7443`.
The same number on two realms is two different accounts, because the full id names the realm. Left unset,
`realm_address` is the first name in `tls.hosts` with the identity port.

**What the address does and does not prove.** There are no public certificate authorities here, so an address is a
name, not proof of ownership. A guild or client that meets a realm learns its address and key together and keeps that
pair; the first realm seen at an address is the one kept, and a different key claiming it is refused. An impostor who
reaches a guild before the real realm could hold that address on that guild, so check a realm's key fingerprint when
it matters (the enrollment link carries it), and use the deny list for realms you do not want.
