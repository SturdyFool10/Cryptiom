# Server settings plan

What Discord's server settings have (observed 2026-11-24 in a real Discord window) and what Cryptiom does about each. Rule for everything below:
end-to-end encrypted or run on members' devices wherever that is possible; where the guild's server must be able to read something to do its
job, the settings say so. Things that need a central Discord service are marked **skip** with the reason.

Legend: `[x]` done, `[ ]` to do, `[~]` partly done, `(skip)` will not be built.

## 1. Server profile and defaults  *(step 1)*
- [x] Rename the server (server menu > Server profile; needs Manage Server)
- [x] Description (what the server is about; shown to people applying)
- [x] Traits: up to 5 short tags
- [x] Default notification level for members who have not chosen one (all messages / only @mentions)
- [ ] Icon picture (stored like an emoji file; shown on the rail)
- [ ] Banner (color presets, later a picture)
- [ ] "Games" list (free text tags, no game database)
- [ ] Private profile switch (only members see the profile) (skip: the server holds the profile, so this could only be a hint to clients)
- [ ] Server tag next to members' names (skip for now: needs boosts on Discord; could be a free text tag later)

## 2. Invites and access
- [~] Invite list (exists: link, uses, expiry, revoke)
- [ ] Pause all invites at once (and resume)
- [ ] Per-invite channel and roles given on join (roles exist in the invite format; no UI)
- [ ] Show inviter, uses, expiry and roles as columns
- [ ] Join modes: invite only / apply to join (applications exist) with one switch
- [ ] Application questions: short answer or paragraph, edit and delete one question, reorder
- [ ] "Apply from profile" (skip: needs public discovery)
- [ ] Discoverable (skip: no central directory; the Discover page stays an honest empty state)
- [ ] Age-restricted server (a notice members confirm before reading, kept on their device)

## 3. Roles
- [x] Create, edit, color, default role, permissions, delete
- [ ] Search roles
- [ ] Member count on each role
- [ ] Drag to reorder (position)
- [ ] Role editor tabs: Display / Permissions / Links / Manage Members
- [ ] Add and remove many members at once from the role editor
- [ ] Search permissions inside the editor
- [ ] "Clear permissions"
- [ ] Missing permissions: Pin Messages, Bypass Slowmode, Kick/Approve/Reject split, Send voice messages shown, Send text-to-speech (skip TTS)
- [ ] Role icon (small picture)
- [ ] Allow anyone to @mention this role (role mention switch)

## 4. Moderation
- [ ] Audit log: who changed what, filter by person and by kind of change
- [ ] Audit log: readable only by people with View Audit Log (author-signed entries)
- [x] Bans list with unban
- [ ] Search bans by name or id
- [ ] Ban reason (kept for admins)
- [ ] Verification level (account age, time in server before sending) enforced by the server from the signed log
- [ ] Require a second factor for moderator actions
- [ ] Restrict member pruning to admins; prune inactive members
- [ ] Safety notifications channel for unusual join activity
- [x] Sensitive-image filtering on each member's own device
- [ ] Server-wide sensitive image policy (admins set the minimum level members' devices apply)
- [ ] AutoMod, run on members' devices (the server cannot read messages): mention spam, spam, flagged words, custom words
- [ ] AutoMod actions: hide the message for the reader, alert a channel, timeout the sender (signed by the detecting moderator device)

## 5. Messages and channels
- [ ] Pin messages (Pin Messages permission), pinned list, pins button in the channel bar
- [ ] Bypass slowmode permission and per-channel slowmode setting in the UI
- [ ] System messages: welcome message on join, a system channel, switches for each kind
- [ ] Welcome message with a sticker prompt (needs stickers)
- [ ] Inactive voice channel and timeout (move idle people)
- [ ] Notification default per channel
- [ ] Channel topics and a topic line in the channel bar
- [ ] Channel bar icons: threads, notifications, pins, member list, search

## 6. Expression
- [x] Custom emoji (no limit)
- [x] Soundboard (no limit)
- [ ] Stickers (pictures, PNG/APNG/GIF/WebP, no limit)
- [ ] Sticker picker in the message box
- [ ] Soundboard button in the voice panel
- [ ] Emoji pictures inline in a line of text (needs the engine)

## 7. Apps and integrations
- [x] Webhooks
- [ ] Followed channels (a channel that reposts another channel's announcements)
- [ ] Bots and apps (skip: needs an app directory and OAuth; webhooks cover posting)
- [ ] Server widget for a website (skip: would publish who is online)

## 8. Community and templates
- [ ] Server template: copy channels, roles, permissions and settings into a new server (no messages, members or files)
- [ ] Template link and "create from template"
- [ ] Community mode, Discovery, Insights (skip: central services)
- [ ] Boosts, boost perks, banner backgrounds, custom invite link (skip: paid Discord features)
