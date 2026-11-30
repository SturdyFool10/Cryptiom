# RFC 0001 v0.2 compliance status

Honest status against the RFC's own release gate (section 21) and the other MUST-level requirements.
"Done" means implemented and covered by an automated test in this repository. It does **not** mean
independently reviewed: section 21 requires an external security review and fuzzing of every decoder,
and neither has happened. The RFC is not fully met; the gaps are listed first.

## Not compliant yet (blocking release)

| RFC | Requirement | State |
|---|---|---|
| 16.1, 16.3 | DTLS-SRTP hop with a relay fingerprint signed by the Installation Key; ICE-lite; TCP/TLS fallback on 443 (optionally via SOCKS5); Opus/VP9/AV1 with simulcast; constant-rate mode | **Not built.** The relay uses a different, custom authenticated UDP hop (amendment 25). It has no TCP fallback, no ICE, no media codecs, and no real audio client has used it. |
| 16.2 | Media rekey on every join/leave/removal and at least every 10 minutes | **Built** (amendment 58): per-sender random keys sealed to the devices in the call, replaced on every roster change, channel epoch change and every 10 minutes. Differs from the RFC's MLS-exporter derivation because that cannot exclude someone who left the call. Not independently reviewed. |
| 18.2 | Incoming webhooks | **Built as amended by the owner** (unsigned, plaintext, shown as unverified; amendment 57, `docs/webhooks.md`). The RFC's signed webhook messages are deliberately not implemented. |
| 19.1-19.4 | PostgreSQL adapter, S3 object storage, distributed eventing, `admin migrate`, membership_version with fail-closed authorization across nodes | **Not built.** Only the SQLite/local profile exists. Multi-process profiles are refused at config validation, not run unsafely. |
| 19.5 | Rollback recovery (restored server announces its heads; clients re-submit newer envelopes) | **Partly built** (amendment 59, `docs/restore.md`): recovery window, rollback and fork detection, and clients re-sending the guild events they signed. **Not built:** re-sending message envelopes. |
| 19.5 | Weekly scheduled restore test | Not scheduled: verifying needs the backup secret key, which should not live on the server. `backup-verify` is an operator command. |
| 10.3, 10.5 | Exclusion encryption so a removal in a shard needs no online member of that shard | **Not built.** OpenMLS does not expose ratchet-tree private node keys (documented in the architecture notes). |
| 10.3 | Load test at 1.2 million simulated members | Not run. |
| 15.x, 13.6 | EXIF stripping, link previews, local search index | Client-side by design. The client does not exist yet. |
| 21 | Independent review of sections 7, 9, 10, 11; coverage-guided fuzzing of every decoder | Not done. A deterministic mutation-fuzz suite exists; it is the floor. |
| Clients | Login/registration, MLS group handling, message view, account vault sync, safety numbers | **MVP built:** the app creates accounts, makes and joins guilds (invite links, no admin online), and chats with end-to-end encryption, tested against a real running server. DMs (also across realms), replies, edits, deletes, reactions, file/image attachments, voice calls, a member list, roles, kick and ban are in. Not built: video, vault sync, history sharing, edits/reactions/attachments, push (the app polls). Names stay plaintext by owner decision. See `docs/getting-started.md`. |

## Section 21 checklist

| Item | State | Notes |
|---|---|---|
| No unauthenticated or plaintext connections; binding verified on every connection | Done | Pinned installation-key TLS (6.3). |
| No silent downgrade of mode, suite or version | Done at the protocol layer | UNSUPPORTED_SUITE paths and tests. Needs review. |
| No email or SMS anywhere | Done | Policy document test; no such schema or config. |
| No admin path that resets credentials, an ARK, or a recovery kit | Done | Admin commands: suspend, unsuspend, delete, invite, approve/reject a registration, backup. An approval only switches an account on exactly as the user registered it. |
| Public-key login primary; every account has a recovery kit | Done on the server | Passkeys (browser + native origins), native Ed25519/P-256, recovery. Client-side prompts not built. |
| Devices certified only by the ARK; log verified and gossiped | Partial | Verification done. Gossip between clients is client work. |
| Every message device-signed, full chain verified by recipients | Done in shared crates | |
| Content, attachments, reactions, edits, mentions, profiles encrypted on the client | Partial | The shared crates do it; no client app runs it. |
| No key escrow | Done by design | |
| Guild events signed and validated by server and clients; server cannot add members or grant permissions | Done | Forged-event tests. |
| Invites and external commits admit with no admin online | Done in shared crates | Not exercised end to end by a client. |
| Removal excludes the removed device before the next message in every shard | Partial | Enforced by the guild state machine for single-shard channels: access is only cut by `remove_rotated`/`ban_rotated`, which prove the rotation was committed first (amendment 46). Sharded large channels still lack exclusion encryption. |
| Large channels encrypt once; epoch cost O(shards) | Partial | Same limitation. |
| Receipts chained; equivocation detected and exportable | Done | |
| Sign-only explicit per message, slow mode on by default | Done | |
| Every write rate limited; account limits span devices | Done | GCRA limiter. Multi-node shared store not built. |
| Client and server UTC timestamps recorded and signed (5.3) | Done | Client display rules (offline/delayed labels, clock warning) are in `cryptiom-client-model::clock`. |
| Media through the relay only; no peer IPs; no third-party STUN | Partial | Relay-only by construction and rosters carry no addresses; but see 16.1 above. |
| No audio-level header extension | Not applicable yet | There is no RTP stack to carry one. |
| No IPs or secrets in logs | Done | Prefix logging off by default; HMAC'd prefixes. |
| Attachments integrity-bound, addressed by ciphertext hash; EXIF stripped | Partial | Attachments done; EXIF stripping is client work. |
| Distributed workers idempotent and fail-closed | Not done | Single process only. |
| Backup, restore and rollback tested; installation identity survives | Partial | Sealed backups, `backup-keygen`, `backup-verify` and tests done. Restoring must also restore `installation.key` (kept as a file beside the data); rollback recovery not built. |
| Independent security review and fuzzing | Not done | |

## Other requirements checked

| RFC | Requirement | State |
|---|---|---|
| 8.1 | Passkeys, hardware keys, native key (Ed25519/P-256), TOTP second factor | Done. Mozilla's `authenticator` crate drives hardware keys on the client. OS passkey stores (Android, Apple, Windows Hello) need a platform back end each. |
| 8.1 | Passwords | **Built differently from the RFC's optional OPAQUE**, by owner decision: a device-side Argon2id hash, re-hashed with a salt on the realm (`docs/accounts.md`). The realm never sees the password, but unlike OPAQUE a network observer of the TLS-protected connection could replay the verifier if TLS were broken. Passkey is the second step when present. |
| 8.5 | Invite-only, approval, and open (proof of work + per-prefix cap) registration | Done (approval added: queue size limit, admin approve/reject). |
| 12.2 | Default rate limits and ceilings | Done for the operations the servers implement. |
| 13.1 | DMs | **Deliberate deviation, by your instruction:** DMs live on the Identity Server and federate between realms, not in a per-installation DM space on a Guild Server, and are not MLS channels on the server side (end-to-end encryption of the payload is client work). The "people sharing a guild" request policy cannot be enforced from an Identity Server, so the default is "requests". |
| 13.2 | Friend request = DM request with a flag; friendship only in the vault | Done: the signed `friend` flag. The server never records a friendship. |
| 13.3 | Encrypted account vault with compare-and-swap entries | Done on the server. |
| 18.1 | Bot badge, separate member list, plaintext warning before adding a bot | Done as client logic (`cryptiom-client-model::members`); no member-list UI yet. |
| 20 | Versioning, critical/optional key handling | Done in the wire crate. |
