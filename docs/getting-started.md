# Setting up and testing Cryptiom (MVP)

## What it does today

* **Accounts:** username + passphrase, recovery codes shown once. Keys never leave your device.
* **Servers (guilds) and channels:** create a server, add channels, share an invite link (works with no admin online).
* **Messages in channels:** end-to-end encrypted. Reply, edit your own, delete your own, react.
* **Direct messages:** find someone by username, first message is a request they accept or decline, replies flow
  after that. Encrypted to each of the other person's devices.
* **Files and images:** drag a file onto the window while a channel is open. Images show inline; other files get a
  **Save** button (saved to `~/Downloads`, never overwriting). Files are encrypted on your device before upload (up to 1 GB per file; pictures over 100 MB ask before they are downloaded to preview).
* **Voice channels:** **+ Voice** creates one (it gets a text chat automatically). Click it to join; mute, deafen and
  leave from the bar under the channel list. Audio is end-to-end encrypted; the relay only forwards ciphertext.
* **Members and moderation:** a member panel on the right of every channel (names, owner, roles). Click a person for
  Message / Kick / Ban / roles (only what you may do is offered). **Roles** (button in the panel) makes roles with
  permission toggles, and lists bans with Unban. Kicking or banning first rotates every channel's encryption keys without the person, and only then removes their access,
  so loss of access means the rotation is already complete. Their device destroys that server's keys and history as soon as
  it notices (within about 1.5 seconds).
* **Unread markers** on servers (`*`) and channels (`(n new)`), local history that survives restarts.
* **UI shape:** left rail (search, DMs, server list that scrolls, one + menu, inbox, account), sidebar, content.
  One tagged search box (`server:`, `user:`, `in:`) covers the rail when open; typing a name offers "Message @name".

**Not there yet (be aware when testing):** video and screen share, a push-to-talk key, per-person volume, more than one device per
account, notifications, fine-grained permission editing (per-channel overwrites),
message history from before you joined, encrypted server/channel names, searching old messages, DMs between
different servers, link previews. See `docs/rfc-compliance.md`.

## 1. Build

You need a recent Rust toolchain, CMake and a C++ compiler (the UI engine builds from source, the first build
takes a long time and needs several GB). Use a target directory with space:

```
export CARGO_TARGET_DIR=$HOME/.cache/cryptiom-target
cargo build -p cryptiom-all-in-one -p cryptiom-app
```

## 2. Run a server

```
mkdir -p dev && cp docs/examples/dev.toml dev/dev.toml    # data_dir defaults to ./dev-data
$CARGO_TARGET_DIR/debug/cryptiom-all-in-one dev/dev.toml
```

It prints two long lines starting `enroll (identity):` and `enroll (guild):`. Keep them: they carry the server's
address, key and certificate, and are what the app pastes in. It also prints a one-time **setup code**
(`setup code : xxxxxx-xxxxxx-xxxxxx-xxxxxx`). A new server has no registration codes: the first account needs the setup code,
becomes the server's admin, and the code stops working. After that, the admin makes the codes everyone else registers with
(in the app: Settings, *Identity Server*). There the admin makes codes (with an end date and a limit on people, or neither), and chooses how everyone else joins: invite only, public (no code, no approval) or approval, with an optional application form.

## 3. Quick check without the UI

```
cargo run --release -p cryptiom-client --example smoke -- "<identity link>" "<guild link>" "<setup code>"
```

It registers two throw-away accounts, makes a guild, joins by invite, and exchanges messages. Five `ok` lines and
`smoke test passed` mean the server side works.

## 4. Test with two people on one machine

Run the app twice with separate profile files:

```
$CARGO_TARGET_DIR/debug/cryptiom-app --profile /tmp/alice.profile
$CARGO_TARGET_DIR/debug/cryptiom-app --profile /tmp/bob.profile
```

Work through this list (it is the whole MVP so far):

1. **Alice window:** paste the identity link, username `alice`, the setup code in the registration code box, a passphrase.
   She becomes the server's admin.
   Write down the recovery codes, click "I have saved them".
2. **Alice:** Settings, *Identity Server*, *Make a code*; copy it.
   **Bob window:** same as Alice, with username `bob` and that code.
3. **Alice:** `+` (left bar) > *Create a server* > paste the **guild** link, name it. You land in `#general`.
   Send a message. Click **+ Channel** and add `random`.
4. **Alice:** click **Invite**, select the link, copy it (Ctrl+C). It is a `cryptiom://share/...` link.
5. **Bob:** `+` > *Join with an invite* > paste. Bob sees the server and both channels. Messages sent before he joined show
   "(sent before you joined...)": that is by design for now.
6. Both: chat in `#general`. Hover a message for **Reply / +1 / Edit / Delete**. Edit and Delete only appear on your own
   messages; try editing and deleting one and check the other window follows within a couple of seconds.
7. **Unread:** in Bob's window switch to `random`, send something from Alice in `#general`: Bob's channel shows `(1 new)`.
8. **Direct messages:** Alice clicks the DM button (top of the left bar), types `bob` in "Message someone", sends a message.
   Bob's DM sidebar shows **MESSAGE REQUESTS**: open it, read it, click **Accept**, reply. Alice sees the reply.
9. **Search:** click Find, type `server:` and pick the server (a chip appears), then a channel name.
10. **Files:** drag a PNG or JPEG from your file manager onto Alice's window while `#general` is open. It appears for both
    of you as an image. Drag a `.txt` file: Bob gets a card with **Save**.
11. **Voice** (use headphones, otherwise your speakers feed back into the microphone): Alice clicks **+ Voice**, names it
    `lounge`. Bob (after a couple of seconds) sees it, both click it. Speak: the other window shows `>` next to your
    name. Try **Mute** and **Deafen**. The server config `dev.toml` already starts the relay (`[relay]`, UDP port 7444).
    If a window says it found no microphone or speakers, the call is refused rather than silently deaf.
12. **Moderation:** with Alice, Bob and Carol in a server: Alice opens **Roles**, makes `Moderators` with *Kick members* and
    *Ban members*, then clicks Carol in the member panel and gives her the role. Carol can now kick Bob (his window says
    he is no longer in the server); Alice and Carol keep chatting. Alice bans Bob: his invite link no longer works; Unban
    from the Roles dialog.
13. **Restart:** close Alice's window, start it again with the same `--profile`, enter the passphrase: servers, channels
    and history are back and she can keep chatting.



## 5. Where things are stored

* **App:** one file per profile (`~/.local/share/cryptiom/profile.bin` by default), encrypted with your passphrase.
  Lose the passphrase and it cannot be read; there is no reset.
* **Server:** `data_dir` has the databases (uploaded files are not in them: each is a file of ciphertext in a `.blobs` folder beside the guild database, which a backup of the database does not include), `installation.key` (the server's identity, back it up) and `root.der`.
  Back up while running with the admin command `backup identity <new-file>` / `backup guild <new-file>`; set
  `backup_public_key` in the config (made by `backup-keygen <secret-file>`) so backups are encrypted, and check them
  with `backup-verify`.
* Server and channel **names** are visible to the server operator for now. Message contents are not.

## 6. Running for other people

At home with a port forward and use from your own network too: see `docs/lan-hosting.md`. Realm and guild server as separate processes or machines: see `docs/homelab.md`.


Voice uses UDP: open the relay port (7444 in the example) as well as the two TCP ports.

The dev config listens on `127.0.0.1` only. To let others connect: put a reachable name or address in `tls.hosts`
and set `listen` to `0.0.0.0:<port>` for both servers, open those TCP ports, restart, and use the **new** enroll links
(they embed the host from `tls.hosts`). This is a private-CA setup: people pin your server through the link, no
public certificate is involved. This is an MVP: do not rely on it for anything sensitive before the independent
security review listed in `docs/rfc-compliance.md`.

## 7. Running the automated tests

```
cargo test --workspace       # about 380 tests, a few minutes, includes full two-person conversations
cargo clippy --workspace --all-targets -- -D warnings
```
