//! Reading an invite link, whichever form it is in.
//!
//! The long forms (`cryptiom://share/..`, `cryptiom://join/..`) carry everything: the guild, the invite, the server's key and certificate. The short form is a host
//! and a code (`chat.example.org/7KQ2M9X-D4TH8WP-A3NR6C1`): the client connects to the host, asks for the signed invite by the id the code gives, and takes the
//! invite for real only if the code vouches for it (`Invite::check_code`), which a server that does not hold the code cannot arrange. The server's key then comes
//! from the connection itself, bound to the installation the invite names.

use super::*;
use cryptiom_invites::{Invite, InviteCode, ParsedLink, parse_short_link};

/// What a link says, with the server it names verified.
pub(crate) struct Resolved {
    pub parsed: ParsedLink,
    pub server: Enrollment,
    /// The inviter's home realm, for a newcomer with no account (only looked up when asked for).
    pub home: Option<Enrollment>,
    /// The guild's name as the invite shows it to someone holding the code (short links only).
    pub name: Option<String>,
    /// The name keys the invite carried (the guild's names up to when it was made can be read with them).
    pub name_keys: Vec<(u32, [u8; 32])>,
    /// For a short link: the invite and its code, so a long form that never needs the server's help to be read again can be made from them.
    coded: Option<(Invite, InviteCode)>,
    long: Option<String>,
}

impl Resolved {
    /// The link to keep for later (an application that waits for an answer): a long form, which can be read again with no lookup, even after the invite has been revoked or used up.
    pub(crate) fn stable_link(&self) -> String {
        match (&self.coded, &self.long) {
            (_, Some(long)) => long.clone(),
            (Some((invite, code)), None) => share_link(&invite.link(&code.secret()), &self.server, self.home.as_ref()),
            (None, None) => String::new(),
        }
    }
}

fn unrooted(address: &str) -> Enrollment {
    Enrollment { address: address.to_owned(), installation_key: [0; 32], root_der: Vec::new() }
}

/// Reads and checks an invite link. `want_home` also finds the inviter's home realm (which costs another connection).
pub(crate) fn resolve_invite(link: &str, want_home: bool) -> Result<Resolved> {
    let link = link.trim();
    if link.starts_with("cryptiom://share/") {
        let (invite, server, home) = parse_share_link(link).map_err(local)?;
        let parsed = parse_link(&invite).map_err(|_| local("the invite is damaged"))?;
        return Ok(Resolved { parsed, server, home, name: None, name_keys: Vec::new(), coded: None, long: Some(link.to_owned()) });
    }
    let short = parse_short_link(link).map_err(|e| match e {
        cryptiom_invites::InviteError::BadCode(why) => local(format!("that is not an invite: {why}")),
        _ => local("that is not an invite link (it looks like chat.example.org/XXXXXXX-XXXXXXX-XXXXXXX)"),
    })?;
    let mut conn = GuildServer::open_offered(transport(&unrooted(&short.address))?)?;
    let invite = conn.find_invite(&short.code.id()).map_err(|e| match e {
        ClientError::Server { code: ErrorCode::NotFound, .. } => local("that invite does not exist any more (it was revoked, has run out, or the code was mistyped)"),
        other => other,
    })?;
    invite.check_code(&short.code).map_err(|_| ClientError::WrongServer("this server's answer does not match the code you were given"))?;
    if invite.server_installation != conn.installation {
        return Err(ClientError::WrongServer("this is not the server the invite was made for"));
    }
    // What was reached, then whatever else the invite lists (a server on a local network and on the internet).
    let mut address = short.address.clone();
    for extra in invite.address.split(',').map(str::trim).filter(|a| !a.is_empty() && *a != short.address) {
        address.push(',');
        address.push_str(extra);
    }
    let server = Enrollment { address, installation_key: conn.key().to_bytes(), root_der: Vec::new() };
    let home = match (&invite.home, want_home) {
        (Some((address, id)), true) => {
            let realm = IdentityServer::open_offered(transport(&unrooted(address))?)?;
            if realm.installation != *id {
                return Err(ClientError::WrongServer("this is not the identity server the invite names"));
            }
            Some(Enrollment { address: address.clone(), installation_key: realm.key().to_bytes(), root_der: Vec::new() })
        }
        _ => None,
    };
    // What the invite shows: the guild's name and the keys its names are sealed under (an invite from before names were sealed has the name alone, as text).
    let preview = invite.open_preview(&short.code);
    let shown = preview.as_deref().and_then(|b| cbor::decode(b, cbor::Limits::new(4096)).ok());
    let name = match &shown {
        Some(v) => v.get(0).and_then(Value::as_text).map(str::to_owned),
        None => preview.and_then(|b| String::from_utf8(b).ok()),
    };
    let name_keys = shown.as_ref().and_then(|v| v.get(1)).map(super::names::NameRing::from_value).unwrap_or_default();
    let parsed = ParsedLink { address: short.address, installation: invite.server_installation, guild: invite.guild_id, invite_id: invite.invite_id, secret: short.code.secret() };
    Ok(Resolved { parsed, server, home, name, name_keys, coded: Some((invite, short.code)), long: None })
}

impl Client {
    /// The guild's name as a short invite shows it to whoever holds the code (so the person can see where it leads before joining). `None` for a long link, which does
    /// not carry one, and for an invite made without one. Looks the invite up on its server, but signs in to nothing.
    pub fn invite_name(link: &str) -> Result<Option<String>> {
        Ok(resolve_invite(link, false)?.name)
    }
}
