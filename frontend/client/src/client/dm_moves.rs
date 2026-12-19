//! People who moved to another identity server, and the conversations that go with them.
//!
//! A person's account number includes the identity server they are on, so moving makes a new one. Whoever had a conversation with them keeps it: the conversation is
//! carried over to the new account, from three places, any of which is enough. (1) The mover's computer sends each person it had a conversation with a notice from the new
//! account, with the proof (its account key log, which says it moved). (2) A guild both are in carries the move, checked by the guild's rules. (3) A key log the old server
//! served that already says so. In every case the proof is the account key log, which only the person's own root key can extend: this device checks that it continues the log
//! it saw of the old account (which it pinned), and ends in a move to the account that is writing. The old identity server need not exist.

use cryptiom_account_keys::{AccountKeyLog, LogEvent};

use super::*;

/// What a move notice starts with: a character no one types, then what it is. The rest is the old account and its key log.
const NOTICE: &str = "\u{1}cryptiom-moved\u{1}";

impl Client {
    /// The account a person has now, if they moved (the one given when they did not). Follows several moves in a row.
    pub(super) fn canonical(&self, peer: &str) -> String {
        let mut now = peer.to_owned();
        for _ in 0..8 {
            match self.profile.moved_peers.iter().find(|(old, _)| *old == now) {
                Some((_, new)) => now.clone_from(new),
                None => break,
            }
        }
        now
    }

    /// Tells each person this account had a conversation with that it moved (best effort: one that cannot be reached still finds out another way). Sent from the new
    /// account, as hidden messages.
    pub(super) fn announce_move(&mut self, old: &AccountRef) {
        let proof: Vec<Vec<u8>> = self.me.log.events().iter().map(|e| e.encode()).collect();
        let Ok(body) = cbor::encode(&Value::Array(proof.into_iter().map(Value::Bytes).collect())) else { return };
        let text = format!("{NOTICE}{}\n{}", Self::peer_hex(old), hex(&body));
        let peers: Vec<String> = self.dms.iter().filter(|d| d.accepted).map(|d| d.peer.clone()).collect();
        for peer in peers {
            if let Err(e) = self.send_hidden(&peer, &text) {
                tracing::debug!(error = %e, "could not tell someone that this account moved");
            }
        }
    }

    /// A direct message that is not shown or kept: what the two computers say to each other.
    fn send_hidden(&mut self, peer: &str, text: &str) -> Result<()> {
        let peer_ref = Self::peer_from_hex(peer)?;
        let access = self.fresh_access()?;
        self.ensure_peer_keys(&peer_ref)?;
        let log = self.peers_log(&peer_ref)?;
        let at = UtcMicros::now();
        let payload = seal_payload(&self.me, &peer_ref, &log, at, text)?;
        let env = DmEnvelope::sign(&self.me.device, self.me.account, peer_ref, at, payload).map_err(local)?;
        self.ident.dm_send(&access, &env.encode())?;
        // Writing to someone means their replies are welcome.
        let _ = self.ident.dm_accept(&access, &peer_ref);
        Ok(())
    }

    /// Takes in a notice, if `text` is one: `Ok(Some(changed))` when it was (whether or not it was believed), `None` when it is an ordinary message. A notice that does not
    /// check out is dropped without a word: it changes nothing and is never shown.
    pub(super) fn take_move_notice(&mut self, sender: &AccountRef, text: &str) -> Option<bool> {
        let rest = text.strip_prefix(NOTICE)?;
        let learned = self.learn_notice(sender, rest).unwrap_or_else(|e| {
            tracing::debug!(error = %e, "ignored a notice of a move that did not check out");
            false
        });
        Some(learned)
    }

    fn learn_notice(&mut self, sender: &AccountRef, rest: &str) -> Result<bool> {
        let (old_hex, body) = rest.split_once('\n').ok_or_else(|| local("a move notice has no proof"))?;
        let old = Self::peer_from_hex(old_hex)?;
        let events = match cbor::decode(&unhex_vec(body).ok_or_else(|| local("the proof is not readable"))?, cbor::Limits::new(256 * 1024)).map_err(local)? {
            Value::Array(items) if items.len() <= cryptiom_constants::shared::guild_state::event::MAX_MOVE_LOG => items.iter().map(|v| v.as_bytes().ok_or_else(|| local("the proof is not a list of events")).and_then(|b| LogEvent::decode(b).map_err(local))).collect::<Result<Vec<_>>>()?,
            _ => return Err(local("the proof is not a short list of events")),
        };
        let proof = AccountKeyLog::from_events(events).map_err(local)?;
        // It must be the log this device saw of the old account, grown by the move to whoever is writing now.
        if proof.moved_to() != Some(*sender) {
            return Err(local("the proof does not say the old account moved to the one writing"));
        }
        let (seq, hash) = self.peers.pin_of(&old).ok_or_else(|| local("this device never saw the old account's key log"))?;
        if !proof.events().iter().any(|e| e.seq == seq && e.hash() == hash) {
            return Err(local("the proof is not the history of the account this device knew"));
        }
        // Their new account's own log must be one we can check before we talk to it.
        self.ensure_peer_keys(sender)?;
        Ok(self.adopt_move(&Self::peer_hex(&old), &Self::peer_hex(sender)))
    }

    /// Records that `old` is now `new` and moves the conversation along: under the new account, with everything said before kept, and the person's replies welcome.
    /// False when it was known already or there is nothing to move.
    pub(super) fn adopt_move(&mut self, old: &str, new: &str) -> bool {
        if old == new || self.profile.moved_peers.iter().any(|(o, _)| o == old) {
            return false;
        }
        self.profile.moved_peers.push((old.to_owned(), new.to_owned()));
        // What this device wrote under its own old account reads as its own under the new one.
        let moved = self.dms.iter().position(|d| d.peer == old);
        let Some(at) = moved else { return true };
        let mut entry = self.dms.remove(at);
        let name = if entry.name.is_empty() { self.display_name(old) } else { entry.name.clone() };
        entry.peer = new.to_owned();
        match self.dms.iter_mut().find(|d| d.peer == new) {
            Some(existing) => {
                existing.history.append(&mut entry.history);
                existing.history.sort_by_key(|m| m.at);
                existing.history.dedup_by(|a, b| a.id == b.id);
                existing.accepted |= entry.accepted;
            }
            None => self.dms.push(entry),
        }
        if let Ok(peer) = Self::peer_from_hex(new)
            && let Ok(access) = self.fresh_access()
        {
            let _ = self.ident.dm_accept(&access, &peer);
        }
        self.notices.push(format!("{name} moved to another server. Your conversation went with them."));
        true
    }

    /// Takes the moves a guild this account is in has recorded (checked by the guild's rules) for anyone this account has a conversation with.
    pub(super) fn learn_moves_from(&mut self, state: &GuildState) {
        let pairs: Vec<(String, String)> = state.moves().map(|(old, new)| (Self::peer_hex(old), Self::peer_hex(new))).collect();
        let mut changed = false;
        for (old, new) in pairs {
            if self.dms.iter().any(|d| d.peer == old) {
                changed |= self.adopt_move(&old, &new);
            }
        }
        if changed {
            let _ = self.save();
        }
    }

    /// After this account moved: what it wrote under the old number reads as its own under the new one.
    pub(super) fn rewrite_own_history(&mut self, old: &AccountRef) {
        let (old, now) = (Self::peer_hex(old), self.my_sender_id());
        for d in &mut self.dms {
            for m in &mut d.history {
                if m.sender == old {
                    m.sender.clone_from(&now);
                }
            }
        }
    }
}
