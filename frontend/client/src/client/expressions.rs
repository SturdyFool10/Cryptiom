//! Custom emoji and soundboard sounds.

use super::*;

impl Client {
    /// Adds a custom emoji (a picture) or a soundboard sound. There is no limit on how many a guild has. The file is checked here first: a
    /// picture must be what its extension says, and a sound must be one this app can play.
    pub fn add_expression(&mut self, guild: &GuildId, sound: bool, name: &str, file_name: &str, bytes: Vec<u8>) -> Result<()> {
        use cryptiom_guild_state::{Expression, ExpressionKind};
        let kind = if sound { ExpressionKind::Sound } else { ExpressionKind::Emoji };
        let name = name.trim().trim_matches(':');
        if !Expression::valid_name(name) {
            return Err(local("a name is 2 to 32 letters, digits or underscores"));
        }
        // A picture (an emoji) is cleaned of its hidden details before it is uploaded.
        let bytes = if sound {
            bytes
        } else {
            match crate::picture::clean(&bytes).map_err(|e| local(e.to_string()))? {
                crate::picture::Cleaned::Picture { bytes, .. } => bytes,
                crate::picture::Cleaned::NotAPicture => bytes,
            }
        };
        let media_type = if sound {
            let media = crate::sound::media_type_for_sound(file_name).ok_or_else(|| local("that does not look like a sound file (MP3, Ogg, Opus, FLAC, WAV, AAC...)"))?;
            // Decoded once now so that a file nobody can play is not added.
            crate::sound::decode(&bytes, media)?;
            media
        } else {
            image_media_type(&bytes).ok_or_else(|| local("an emoji is a PNG, JPEG, GIF or WebP picture"))?
        };
        let hash = cryptiom_attachments::sign_only_digest(&bytes);
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| c.with_conn(gi, |conn, session, _| conn.upload_expression(session, guild, &hash, &bytes)))?;
        let id: [u8; 16] = cryptiom_crypto_suite::random::array().map_err(local)?;
        let expression = Expression { id, kind, name: name.to_owned(), media_type: media_type.to_owned(), hash, size: bytes.len() as u64 };
        self.guild_event(guild, EventBody::ExpressionUpsert { expression })?;
        self.expression_files.insert(hex(&hash), std::sync::Arc::new(bytes));
        Ok(())
    }

    /// Renames an emoji or sound.
    pub fn rename_expression(&mut self, guild: &GuildId, id: &str, name: &str) -> Result<()> {
        let old = self.guild_expression(guild, id)?;
        let name = name.trim().trim_matches(':');
        if !cryptiom_guild_state::Expression::valid_name(name) {
            return Err(local("a name is 2 to 32 letters, digits or underscores"));
        }
        self.guild_event(guild, EventBody::ExpressionUpsert { expression: cryptiom_guild_state::Expression { name: name.to_owned(), ..old } })
    }

    pub fn delete_expression(&mut self, guild: &GuildId, id: &str) -> Result<()> {
        self.guild_event(guild, EventBody::ExpressionDelete { expression_id: unhex(id)? })
    }

    pub(super) fn guild_expression(&mut self, guild: &GuildId, id: &str) -> Result<cryptiom_guild_state::Expression> {
        let gi = self.index(guild)?;
        let id: [u8; 16] = unhex(id)?;
        self.with_conn(gi, |conn, session, c| Ok(conn.state(session, guild, &mut c.ident, &mut c.peers)?.expressions().into_iter().find(|(e, _)| e.id == id).map(|(e, _)| e.clone())))?.ok_or_else(|| local("no such emoji or sound"))
    }

    /// The file of an emoji or sound by its hex hash: from this run's memory, or fetched (and checked against the hash).
    pub fn expression_file(&mut self, guild: &GuildId, hash: &str) -> Result<std::sync::Arc<Vec<u8>>> {
        if let Some(f) = self.expression_files.get(hash) {
            return Ok(f.clone());
        }
        let wanted: [u8; 32] = unhex(hash)?;
        let gi = self.index(guild)?;
        let bytes = self.with_retry(gi, |c| c.with_conn(gi, |conn, session, _| conn.download_expression(session, guild, &wanted)))?;
        let bytes = std::sync::Arc::new(bytes);
        self.expression_files.insert(hash.to_owned(), bytes.clone());
        Ok(bytes)
    }

    /// Plays a soundboard sound to everyone in the call you are in (which must be in this guild). Needs the right to use the soundboard
    /// there, and a microphone that is not muted. The sound goes out the way your voice does, so a moderator's mute silences it too.
    pub fn play_sound(&mut self, guild: &GuildId, hash: &str) -> Result<()> {
        let (call_guild, channel) = self.call.as_ref().map(|c| (c.guild, c.channel)).ok_or_else(|| local("join a voice channel first"))?;
        if call_guild != *guild {
            return Err(local("you are in a call in another server"));
        }
        if !self.my_permissions_in(guild, &channel)?.contains(Permissions::USE_SOUNDBOARD) {
            return Err(local("you may not use the soundboard here"));
        }
        if self.call.as_ref().is_some_and(|c| c.muted || c.server_muted) {
            return Err(local("unmute yourself to play a sound"));
        }
        let media = self.guilds.iter().find(|g| g.id == *guild).and_then(|g| g.admin.expressions.iter().find(|e| e.hash == hash)).map(|e| e.media_type.clone()).ok_or_else(|| local("no such sound"))?;
        let bytes = self.expression_file(guild, hash)?;
        let pcm = crate::sound::decode(&bytes, &media)?;
        if let Some(c) = &self.call {
            c.handle.play_sound(pcm);
        }
        Ok(())
    }

    /// Stops the sound being played into the call.
    pub fn stop_sound(&mut self) {
        if let Some(c) = &self.call {
            c.handle.stop_sound();
        }
    }
}
