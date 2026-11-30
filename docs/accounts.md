# Accounts and signing in

## What an account is

A realm account has a **username** (3 to 32 characters of a-z, 0-9, `_` and `-`), a **password**, and a **number**: a
unique 64-bit integer the realm picks at random. Its full id is `<number>@<realm address>`, for example
`12345678901234567890@chat.example.com:7443`, so the same number on two realms is two different accounts. The realm
address is the one name the operator chose for the realm (`realm_address` in the identity section of its config).

## Passwords: the realm can check one but never learns it

1. On your device the password is stretched with Argon2id, using a salt made from the realm address and your username.
   The result (the *verifier*) is all that is ever sent. The cost (memory, passes) is set by the realm and published in
   its hello; the app refuses a realm that asks for more than 512 MiB or more than 10 passes.
2. The realm hashes the verifier again with its own random salt before storing it. A stolen database therefore holds
   neither passwords nor anything that logs in, and guessing a password from it means redoing the heavy device-side hash
   for every guess.
3. A wrong password, an unknown username and a locked-out username answer the same way, in the same time. Guesses are
   limited to 10 per username per 10 minutes.

A stronger design, where the realm learns nothing even in transit (OPAQUE), is not used: its Rust crate is pre-release.

## Passkey as the second step

If the account has a passkey, the password alone never opens a session. The realm answers with a one-use ticket and a
challenge; the authenticator signs it; only then are tokens issued. A failed attempt burns the ticket, so the person
starts again from the password. If an account has a passkey but the server has passkeys switched off, sign-in is refused
rather than quietly falling back to the password. User verification (PIN, biometric) raises the session to assurance 2.

### Adding a passkey, and signing in with it

In Settings, **Add a security key** or **Add a passkey on my phone (QR code)**.

* **Security key** (USB, NFC or Bluetooth): plug it in or hold it up, touch it, type its PIN if it asks. This uses Mozilla's
  `authenticator` library. The same library is what reaches the platform's own passkey support where there is one
  (Windows); on Linux there is no platform passkey store, so a security key is the local option.
* **Phone, by QR code**: the app shows a QR code (drawn with rounded modules). Scan it with the phone's camera and choose
  the passkey option; the phone announces itself over Bluetooth, which proves it is next to this computer, and the two
  talk through an end-to-end encrypted tunnel (the FIDO "hybrid" transport). The phone's passkey manager makes the
  passkey and asks for its fingerprint or PIN. Needs a Bluetooth adapter on this computer, and a phone with passkeys
  (Android, iOS). The phone's vendor relays the encrypted tunnel (Apple's or Google's server, picked by the phone): it
  sees that two devices connected, never what they say. This is the only third party involved, and only if you choose
  this method. The hybrid code comes from the `webauthn-authenticator-rs` library, which says its implementation is
  incomplete and not security reviewed.

The realm's challenge lasts about two minutes, so finish the ceremony in that time. The app remembers which method you
used (in a small `.passkey` file beside the profile; it is not secret) so the next sign-in asks the same way.

The realm must list a `https://` origin in its passkey settings for the phone method (a phone is asked on behalf of a
web address); the app's own origin is used for security keys. The realm accepts an origin written with or without a
trailing slash, since libraries differ.

**Tested:** the whole flow with a software passkey standing in for the phone or key (the realm accepts what it makes,
then needs it to sign in, and refuses another passkey), the QR drawing, and the bridge to the library. **Not tested here:**
a real phone, Bluetooth, a real security key or Windows Hello, which need hardware.

## Sessions

The app signs in once and then renews its session with the device key (a refresh the realm accepts only from a certified
device). If that fails it signs in again with the verifier saved in its encrypted profile. That saved value can log in to
the realm, so it is protected exactly like the device keys: only inside the profile, which needs your device passphrase.
Changing the password (Settings) needs the current one again and ends every other session. A lost password is reset with a
recovery code, which also replaces the password and ends all sessions.

The device-key "native" login of earlier versions is removed.

## Getting back in with no computer left

If every computer that had the account is gone, choose "I already have an account", then "I lost all my computers", and
give the server link, username, one recovery code and a new password. The account's keys are replaced, every old
computer and passkey is removed, the communities come back and the app shows a fresh set of recovery codes (the used one
no longer works). Old messages stay on the old computers.

## Signing in on a new computer with only a password

"I already have an account" asks for the server link, username and password (leave the pairing code empty). No other
computer has to be on, and no recovery code is used. How it works: every computer that has the account keeps a copy of
its secret keys in your account vault, sealed with a key made from your password *on the device* (a second Argon2id with a
different salt from the one that makes the sign-in value, so the server cannot open it). The server signs you in as
usual (password, plus passkey if you have one), hands over the sealed copy, and the new computer opens it with the
password, certifies itself in your account's key log, and joins your communities from the vault's list.

The trade-off, plainly: anyone who gets the sealed copy (the server operator, or a thief of its database) and guesses your
password can open it, and with it can act as you and read what you can. Before, guessing the password only let them
sign in. Use a long password; operators can raise the hashing cost. The copy is replaced whenever you change your
password. Accounts made before this existed have no copy until their password is changed once (or they are added with a
pairing code, which saves it).

## Which ways in, by account type

| Account | Ways to sign in |
|---|---|
| No passkey | username + password; or a recovery code, then the username |
| With a passkey | username + password, then the passkey; or the passkey alone (no username to type); or a recovery code, then the username |

A passkey used alone must be unlocked with its PIN or fingerprint (the server refuses a bare touch), so it is two factors by
itself. If the security key or phone holds passkeys for several accounts on the same server, the app shows a "choose which
account" list and the server learns the account from the passkey you pick. The username comes back from the server, so you
never type it. A new computer still needs the password after the passkey, only to open the account's saved keys (they are
sealed to the password, and a passkey cannot open them); on a computer that already has the profile, unlocking works as before.
Using a recovery code replaces the password, removes the passkeys and ends every session, so it is the way in when the passkey
is lost. The passkey-alone path needs a passkey that the authenticator stores itself (a "discoverable" one); phones always do,
and most current security keys do.

## Several accounts on one computer

Each account is its own encrypted profile file with its own passphrase: `profile.bin`, then `profile-2.bin`, `profile-3.bin` beside it.
A plain `.label` file next to each holds the username so the chooser can name an account before it is unlocked (local to this computer).

One account is shown at a time, but every account you have unlocked stays signed in and online in the background: it keeps receiving
messages, and the account list marks it "new activity" when something arrives. Switching to an unlocked account needs no passphrase;
switching to a locked one asks for its passphrase. Switching ends a voice call (voice is one place at a time) and clears everything the
window held of the previous account (pictures, open dialogs, typed text) before showing the next.

"Remove from this computer" (right-click an account, or the button on its unlock screen) deletes its profile, label and passkey-method
files here, after a confirmation. The account stays on its server; this computer remains on its list of computers until it is revoked
from another one (an account cannot revoke the computer it is using).
