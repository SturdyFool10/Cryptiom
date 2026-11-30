# Restoring a server from a backup

A restored database is older than what members remember. RFC 0001 section 19.5 asks that members be able to
repair it. Here is what happens and what you do.

## What the operator does

1. Restore the guild database and `installation.key` (see `docs/getting-started.md` on backups).
2. In `guild-server.toml` set, for the first start only:

   ```toml
   [guild]
   recovery_minutes = 30
   ```

3. Start the server. It prints "recovery: ..." and, for 30 minutes, accepts only guild events that members signed
   before this start, and refuses new messages (with a clear "restored from a backup" message). Remove the setting
   afterwards.

## What members' apps do

Every app keeps a copy of each community's event log. When the server's log is shorter than the copy, the app:

- sends back, unchanged, the events this device signed that the server lost (the server accepts them because they
  chain onto its head and are correctly signed; it cannot make or change events);
- tells the person what was restored, and shows a red banner for anything it could not restore (events signed by
  people who have not opened the app yet; they restore theirs when they do);
- shows a **DANGER** banner if the server's history *disagrees* with the copy rather than being shorter. That means
  the server is showing a different history, not just an older one.

## What is not recovered

- **Messages.** Encrypted messages sent after the backup are lost from the server. Each person's own device still
  has the messages it received and sent, but they are not sent back to the server or to people who had not yet
  fetched them.
- **Events signed on another device** than the one that opens the app, until that device does.
- **Voice, presence and webhook posts** are not part of the guild log. Presence is rebuilt by clients; webhook
  posts after the backup are lost.
- Someone who joined after the backup is missing until their join event is sent back by their own device.
