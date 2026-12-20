//! This person's card and picture, and everyone else's.

use super::*;

/// How often a guild's cards are looked for between beats while someone in it has none that was seen.
const CARD_LOOK_EVERY: Duration = Duration::from_secs(5);

impl Client {
    /// The card you show others, and your avatar picture if you have one.
    pub fn my_card(&self) -> (crate::card::Card, Option<Vec<u8>>) {
        (
            self.profile.card.card.clone(),
            self.profile.card.avatar.clone(),
        )
    }

    /// Changes what you show others: the card fields, and (with `Some`) the avatar picture's file contents or (with
    /// `Some(empty)`) removing it. Saved in your profile and published to every server at the next beat.
    pub fn set_my_card(&mut self, card: crate::card::Card, avatar: Option<Vec<u8>>) -> Result<()> {
        card.check()?;
        let avatar = match avatar {
            Some(a) if a.is_empty() => Some(None),
            Some(a) => {
                if a.len() > crate::card::MAX_AVATAR {
                    return Err(local(format!(
                        "that picture is {} KiB; avatars may be at most {} KiB",
                        a.len() / 1024,
                        crate::card::MAX_AVATAR / 1024
                    )));
                }
                if !crate::card::looks_like_image(&a) {
                    return Err(local("that file is not a PNG, JPEG, GIF or WebP picture"));
                }
                // Cleaned of its hidden details before it is published to a single server (and before the realm gets a copy).
                let a = match crate::picture::clean(&a).map_err(|e| local(e.to_string()))? {
                    crate::picture::Cleaned::Picture { bytes, .. } => bytes,
                    crate::picture::Cleaned::NotAPicture => return Err(local("that file is not a PNG, JPEG, GIF or WebP picture")),
                };
                Some(Some(a))
            }
            None => None,
        };
        self.profile.card.card = card;
        let avatar_change = avatar.clone();
        if let Some(a) = avatar {
            self.profile.card.avatar = a;
        }
        self.cards.dirty = true;
        self.save()?;
        // The realm keeps a copy of the picture, so people can still get it when the servers' own copies are gone (they are held
        // in memory) and this computer is off.
        if let Some(a) = avatar_change {
            let outcome = self
                .fresh_access()
                .and_then(|access| self.ident.put_avatar(&access, a.as_deref()));
            if let Err(e) = outcome {
                self.note(format!("Your profile was saved, but your realm could not keep a copy of the picture ({}).", e.user_message()));
            }
        }
        self.beat();
        Ok(())
    }

    /// An avatar picture by its id (hex hash), once fetched.
    pub fn avatar_bytes(&self, id: &str) -> Option<&[u8]> {
        if let Some(mine) = &self.profile.card.avatar
            && crate::card::avatar_hash(mine)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                == id
        {
            return Some(mine.as_slice());
        }
        self.cards.avatars.get(id).map(Vec::as_slice)
    }

    /// Avatars that arrived since the last call, by id, for the interface to load.
    pub fn take_new_avatars(&mut self) -> Vec<String> {
        std::mem::take(&mut self.cards.fresh_avatars)
    }

    /// The avatar id of anyone whose card we have verified (or ourselves), as hex of the picture's hash.
    pub fn avatar_id_of(&self, account: &str) -> Option<String> {
        if account == self.my_sender_id() {
            return self.my_avatar_id();
        }
        self.cards
            .seen
            .get(account)
            .and_then(|(v, _)| v.avatar.clone())
    }

    /// Your own avatar's id, if you have one.
    pub fn my_avatar_id(&self) -> Option<String> {
        self.profile.card.avatar.as_deref().map(|a| {
            crate::card::avatar_hash(a)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        })
    }

    /// Publishes our card to one guild (when it changed or the guild is new to us), then reads everyone's, checks each against its
    /// author's key log, and fetches the pictures we do not have yet. Best effort, like presence.
    /// Between beats: our card goes out as soon as it changes or the guild has a key to seal it under, and the guild's cards are looked for every few seconds for as long as
    /// someone in it has none that this device has seen (a new member, or one who has only now been given the key their card is sealed under), so a card shows within
    /// seconds and not at the next beat.
    pub(super) fn tend_cards(&mut self, gi: usize) {
        let Some(guild) = self.guilds.get(gi).map(|g| g.id) else { return };
        let me = self.my_sender_id();
        let sealable = self.name_ring(gi).newest_epoch().is_some();
        let unpublished = self.cards.dirty || !self.cards.published_to.contains(guild.as_bytes()) || (sealable && !self.cards.published_sealed.contains(guild.as_bytes()));
        let someone_unseen = self.guilds.get(gi).is_some_and(|g| g.admin.members.iter().any(|m| m.account != me && !self.cards.seen.contains_key(&m.account)));
        let looked_lately = self.cards.last_look.get(guild.as_bytes()).is_some_and(|t| t.elapsed() < CARD_LOOK_EVERY);
        if unpublished || (someone_unseen && !looked_lately) {
            self.cards.last_look.insert(*guild.as_bytes(), Instant::now());
            self.exchange_cards(gi, guild);
        }
    }

    pub(super) fn exchange_cards(&mut self, gi: usize, guild: GuildId) {
        let me_hex = self.my_sender_id();
        let sealable = self.name_ring(gi).newest_epoch().is_some();
        if self.cards.dirty || !self.cards.published_to.contains(guild.as_bytes()) || (sealable && !self.cards.published_sealed.contains(guild.as_bytes())) {
            let (card, avatar) = (
                self.profile.card.card.clone(),
                self.profile.card.avatar.clone(),
            );
            let hash = avatar.as_deref().map(crate::card::avatar_hash);
            let signed = card.sign(
                hash,
                UtcMicros::now().as_unix_micros(),
                &self.me.device,
                &self.me.device_id(),
            );
            // Sealed under the key the guild's names are sealed under, so the guild's server stores a member's card and picture without reading them (a guild with no key yet
            // gets them as they were).
            let ring = self.name_ring(gi);
            let (signed, avatar) = match ring.newest_epoch() {
                Some(e) => match (ring.seal_blob(b"card", e, &signed), avatar.as_deref().map(|a| ring.seal_blob(b"avatar", e, a)).transpose()) {
                    (Ok(c), Ok(a)) => (c, a),
                    _ => return,
                },
                None => (signed, avatar),
            };
            if self
                .with_conn(gi, |conn, session, _| {
                    conn.set_profile(session, &guild, &signed, avatar.as_deref())
                })
                .is_ok()
            {
                self.cards.published_to.insert(*guild.as_bytes());
                if sealable {
                    self.cards.published_sealed.insert(*guild.as_bytes());
                }
            }
        }
        let Ok(list) = self.with_conn(gi, |conn, session, _| conn.profiles(session, &guild)) else {
            return;
        };
        let unknown: Vec<AccountRef> = list
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| !self.peers.knows(a))
            .collect();
        if !unknown.is_empty() {
            let _ = self.peers.refresh(&mut self.ident, unknown);
        }
        let mut wanted: Vec<(AccountRef, String)> = vec![];
        let ring = self.name_ring(gi);
        for (who, bytes) in list {
            let hex_id = Self::peer_hex(&who);
            if hex_id == me_hex {
                continue;
            }
            // A card sealed under a key this device does not hold yet waits for it.
            let Some(bytes) = ring.open_blob(b"card", &bytes) else { continue };
            // Their key log may not be cached yet; it is fetched when their messages are read, and the card is checked again next beat.
            let Some((card, avatar, sent_at)) = crate::card::Card::open(&bytes, &who, &self.peers)
            else {
                continue;
            };
            if self
                .cards
                .seen
                .get(&hex_id)
                .is_some_and(|(_, at)| *at >= sent_at)
            {
                continue;
            }
            let avatar = avatar.map(|h| h.iter().map(|b| format!("{b:02x}")).collect::<String>());
            if let Some(a) = &avatar
                && !self.cards.avatars.contains_key(a)
            {
                wanted.push((who, a.clone()));
            }
            self.cards.seen.insert(
                hex_id.clone(),
                (crate::card::CardView { card, avatar }, sent_at),
            );
            self.presence_changed = true;
        }
        for (who, id) in wanted.into_iter().take(6) {
            // The server's copy first; for someone of our own realm, the realm's copy if the server has none.
            let from_server =
                self.with_conn(gi, |conn, session, _| conn.avatar(session, &guild, &who));
            let fetched = match from_server {
                Ok(b) => Ok(b),
                Err(e) if who.issuer == self.me.account.issuer => self
                    .fresh_access()
                    .and_then(|access| self.ident.avatar_of(&access, &who))
                    .map_err(|_| e),
                Err(e) => Err(e),
            };
            if let Ok(bytes) = fetched.map(|b| ring.open_blob(b"avatar", &b).unwrap_or_default())
                && bytes.len() <= crate::card::MAX_AVATAR
                && crate::card::avatar_hash(&bytes)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    == id
            {
                self.cards.avatars.insert(id.clone(), bytes);
                self.cards.fresh_avatars.push(id);
            }
        }
        if self.cards.dirty && gi + 1 == self.guilds.len() {
            self.cards.dirty = false;
        }
    }
}
