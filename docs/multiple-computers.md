# Using one account on more than one computer

## Adding a computer

On the computer that already has the account: **Settings, Add another computer**. It shows a code such as
`a1b2c3d4e5f60718-bafu-kemi-ridu-sota-4821`. On the new computer, choose **I already have an account on another computer**, enter
the server link, your username and password, the code, and a passphrase for the new computer (and say whether your account uses
a security key or a phone passkey).

What happens:

1. The two computers run a password-authenticated key exchange (SPAKE2) through your realm's relay. The relay carries bytes it cannot
   read; a wrong code gives different keys, both sides notice, the session is burned, and nothing is shared. A code works for
   one attempt and lasts ten minutes.
2. The new computer sends the public halves of its own new device keys. The existing one certifies them with your account root key,
   records the new computer in your account's key log, and sends back the certificate, the root key, and the list of communities
   you are in, all encrypted under the key from step 1.
3. The new computer checks the realm's signed log really lists it, then signs in with your password (and passkey), and joins every
   community's channels with its own keys. No other member has to be online, and none has to do anything.

**What the new computer cannot do:** read anything said before it joined. End-to-end encrypted history stays on the computers that held
the keys then. Direct messages sent to you reach every computer you have; ones you sent from another computer do not appear on it.

## Revoking a computer

Settings lists your computers. **Revoke** on a lost one:

* writes a revocation to your account's key log, so the realm ends its sessions and nobody accepts it again;
* tells each community's server to re-read your key log now, so it stops taking that computer's messages at once;
* removes the computer from every channel's key group, so it can read nothing sent afterwards. It keeps what it had already received.

The computer you are using cannot be revoked from itself. If some communities were unreachable, say so and can be finished by revoking again.

## Limits

* The second computer holds the account root key too (that is what lets it add or revoke others). Treat every computer as the account.
* A community's owner's second computer joins the owner's channels by citing the guild's creation as its admission.
