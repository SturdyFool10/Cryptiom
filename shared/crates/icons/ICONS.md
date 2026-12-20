# Icons

All icons are 24x24 SVGs from [Tabler Icons](https://tabler.io/icons), MIT licence (`LICENSE-TABLER.txt`,
Copyright (c) 2018-2026 The Tabler Authors). They are compiled into the binary (`include_str!`); see `src/lib.rs`.
Files were renamed to their canonical Tabler names; the "Source" column keeps where each came from. `copy-filled` and
`star-filled` are Tabler's *filled* variants; everything else is outline. `bell` and `download` existed in both
sources (same drawing); the copy with an explicit `stroke` attribute was kept.

Everything found in `vertexlauncher` and `~/Downloads` is included except the two files below. Icons marked
"reserved" have no feature yet; icons marked "available asset only" are commerce icons kept because they were asked
for, but Cryptiom has no store, payments or premium tier, so **no screen may use them**.

## Icons

| Icon | Used for | Source |
|---|---|---|
| `adjustments` | Settings sliders: appearance and audio levels | vertexlauncher (`adjustments.svg`) |
| `alert-square` | Errors | vertexlauncher (`error.svg`) |
| `alert-triangle` | Warnings: wrong clock, unverified sender, risky file | vertexlauncher (`warn.svg`) |
| `antenna-bars-1` | Voice connection quality: very poor | vertexlauncher (`antenna-bars-1.svg`) |
| `antenna-bars-2` | Voice connection quality: poor | vertexlauncher (`antenna-bars-2.svg`) |
| `antenna-bars-3` | Voice connection quality: fair | vertexlauncher (`antenna-bars-3.svg`) |
| `antenna-bars-4` | Voice connection quality: good | vertexlauncher (`antenna-bars-4.svg`) |
| `antenna-bars-5` | Voice connection quality: excellent | vertexlauncher (`antenna-bars-5.svg`) |
| `antenna-bars-off` | Voice connection lost | vertexlauncher (`antenna-bars-off.svg`) |
| `arrows-maximize` | Expand an image or panel | vertexlauncher (`arrows-maximize.svg`) |
| `arrows-minimize` | Collapse an image or panel | vertexlauncher (`arrows-minimize.svg`) |
| `bell` | Inbox and notification settings | Downloads (`bell.svg`) |
| `bell-ringing` | Inbox with something unread | vertexlauncher (`bell-ringing.svg`) |
| `books` | Files shared in a channel (gallery) | vertexlauncher (`library.svg`) |
| `browser` | Open a link in the system browser | vertexlauncher (`browser.svg`) |
| `check` | Confirm, accepted, saved | vertexlauncher (`check.svg`) |
| `chevron-down` | Open a drop-down; expanded category | vertexlauncher (`chevron-down.svg`) |
| `chevron-right` | Collapsed category; next | vertexlauncher (`chevron-right.svg`) |
| `chevron-up` | Close a drop-down | vertexlauncher (`chevron-up.svg`) |
| `copy` | Copy an invite link or an id | vertexlauncher (`restore.svg`) |
| `copy-filled` | Copy, active state | vertexlauncher (`copy.svg`) |
| `download` | Save an attached file | Downloads (`download.svg`) |
| `edit` | Edit your message | vertexlauncher (`edit.svg`) |
| `eye` | Show a passphrase | Downloads (`eye.svg`) |
| `eye-off` | Hide a passphrase | Downloads (`eye-off.svg`) |
| `folder` | Files and the Downloads folder | vertexlauncher (`folder.svg`) |
| `gamepad` | Game activity shown | Cryptiom (drawn after Tabler's `device-gamepad-2`; the slashed one adds a diagonal line) |
| `gamepad-off` | Game activity hidden | Cryptiom (drawn after Tabler's `device-gamepad-2`; the slashed one adds a diagonal line) |
| `gavel` | Moderation: kick, ban, roles | vertexlauncher (`legal.svg`) |
| `headphones` | Hearing the call (not deafened) | Downloads (`headphones.svg`) |
| `headphones-off` | Deafened | Downloads (`headphones-off.svg`) |
| `home` | Direct messages home | vertexlauncher (`home.svg`) |
| `info-circle` | Information notices | vertexlauncher (`info-circle.svg`) |
| `link` | An invite link | Downloads (`link.svg`) |
| `lock-cancel` | Access lost: removed, banned, keys destroyed on this device | Downloads (`lock-cancel.svg`) |
| `lock-key` | End-to-end encrypted; passphrase prompts | Downloads (`lock-key.svg`) |
| `menu-2` | Menu in a narrow window | vertexlauncher (`menu-2.svg`) |
| `microphone` | Microphone on | Downloads (`microphone.svg`) |
| `microphone-off` | Muted | Downloads (`microphone-off.svg`) |
| `minus` | Remove; zoom out | vertexlauncher (`minus.svg`) |
| `paint` | Appearance and themes (free for everyone) | vertexlauncher (`skin_selector.svg`) |
| `plus` | The add / discover menu; zoom in | vertexlauncher (`plus.svg`) |
| `refresh` | Reconnect or retry | vertexlauncher (`refresh.svg`) |
| `search` | Search: find or start a conversation | vertexlauncher (`discover.svg`) |
| `settings` | Settings (next to your account) | vertexlauncher (`settings.svg`) |
| `share` | Share an invite | vertexlauncher (`share.svg`) |
| `star-filled` | Favourite or pinned | vertexlauncher (`star.svg`) |
| `text-scan-2` | Audit log and diagnostics (planned) | vertexlauncher (`log.svg`) |
| `brand-steam` | Linked game account badge (reserved: no Steam integration yet; a third-party mark with its own terms) | vertexlauncher (`brand-steam.svg`) |
| `credit-card` | Available asset only: Cryptiom has no store, payments or premium tier, so no screen uses it | Downloads (`credit-card.svg`) |
| `dice-6` | A random picker or roll command (reserved) | vertexlauncher (`dice.svg`) |
| `gift-card` | Available asset only: Cryptiom has no gifting or store, so no screen uses it | Downloads (`gift-card.svg`) |
| `player-play` | Play a video (and the button over a video's picture) | vertexlauncher (`play.svg`) |
| `player-stop` | Stop playback (reserved) | vertexlauncher (`stop.svg`) |
| `player-pause` | Pause a video | Tabler |
| `repeat` | Play a video again when it ends | Tabler |
| `player-skip-back` | Previous song in the music player | Tabler |
| `player-skip-forward` | Next song in the music player | Tabler |
| `music` | A song with no cover picture; the music player | Tabler |
| `repeat-once` | Play this song again when it ends | Tabler |
| `arrows-shuffle` | Play the songs of a list in a random order, in the music player | Tabler |
| `chevron-left` | Back, in a menu of the video player | Tabler |
| `badge-cc` | Captions of a video | Tabler |
| `picture-in-picture` | Keep a video playing in a small window while you use the app | Tabler |
| `shopping-cart` | Available asset only: Cryptiom has no store, so no screen uses it | vertexlauncher (`shopping-cart.svg`) |
| `square-rotated` | A diamond badge for a role or status (reserved) | vertexlauncher (`square-rotated.svg`) |
| `switch-3` | Switch account or server (reserved) | vertexlauncher (`switch.svg`) |
| `terminal` | A command or code-block marker (reserved) | vertexlauncher (`terminal.svg`) |
| `terminal-2` | Bot badge in the member list | vertexlauncher (`terminal-2.svg`) |
| `triangle-left` | The pointer on the side of a profile card that opens beside the account button | Cryptiom (own drawing, filled; not from Tabler) |
| `trash-x` | Delete a message or channel | vertexlauncher (`trash-x.svg`) |
| `unlink` | Revoke an invite link | Downloads (`unlink.svg`) |
| `user` | A person or your profile; the member-list toggle's neighbour | Downloads (`user.svg`) |
| `users` | Show or hide the member list of a server | Downloads (`users.svg`) |
| `users-group` | The member list; group conversations | vertexlauncher (`users-group.svg`) |
| `volume-off` | Speakers off | Downloads (`volume-off.svg`) |
| `volume` | Voice channel; speakers on | Downloads (`volume.svg`) |
| `volume-priority` | Priority speaking in a call (the volume icon with an up arrow; drawn for Cryptiom in the Tabler style) | Cryptiom |
| `phone-x` | Leave the call | Tabler |
| `device-tv` | Go live in a call | Tabler |
| `video` | Camera on in a call | Tabler |
| `video-off` | Camera off in a call | Tabler |
| `crown` | A person's standing in the member list (owner, admin, elevated), as Tabler's filled crown, upright in the file and turned to the facing the person chose at run time (`Icon::turned` wraps the one drawing in a `rotate`) | Tabler |
| `hash` | A text channel (the slanted # reads as italic) | Tabler (`hash.svg`, written out from the published drawing) |
| `arrow-back-up` | Reply to a message | Tabler (`arrow-back-up.svg`, written out from the published drawing) |
| `mood-smile` | Add a reaction | Tabler (`mood-smile.svg`, written out from the published drawing) |
| `dots` | More actions on a message | Tabler (`dots.svg`, written out from the published drawing) |
| `user-plus` | Invite people to a server | Downloads (`user-plus.svg`) |
| `x` | Close, cancel, remove a chip or a reply | vertexlauncher (`x.svg`) |

## Not included

| File | Why not |
|---|---|
| `Vertex.svg` | The Vertex launcher's own logo, not ours. |
| `confetti.svg` | Left out by decision. |
| `brand-apple` | Platform badge for an Apple device (reserved; a third-party mark with its own terms) | Downloads (`brand-apple.svg`) |
| `brand-qq` | Linked account badge (reserved: no QQ integration; a third-party mark with its own terms) | Downloads (`brand-qq.svg`) |
| `brand-windows` | Platform badge for a Windows device (reserved; a third-party mark with its own terms) | Downloads (`brand-windows.svg`) |
| `device-gamepad-2` | Game activity or controller (reserved) | Downloads (`device-gamepad-2.svg`) |
| `device-mobile` | A phone among your devices; the phone passkey flow (reserved) | Downloads (`device-mobile.svg`) |
| `devices-pc` | A computer among your devices (reserved) | Downloads (`devices-pc.svg`) |
| `keyboard` | Typing indicator shown for this server (toggle on) | Downloads (`keyboard.svg`) |
| `keyboard-off` | Typing indicator hidden for this server (toggle off) | Downloads (`keyboard-off.svg`) |

## Rules

* Add an icon by putting `name.svg` in `assets/` with its Tabler name, listing it in `src/lib.rs`, and adding a row here.
  The tests fail until all three agree, and reject any SVG with scripts, external references, styles or embedded images.
* Never use commerce, payment or premium-upsell icons in the UI.
* If the app shows a third-party notices screen, show `icons::NOTICE` and `icons::LICENSE`.
