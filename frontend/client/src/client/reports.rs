//! Reporting a message to a guild's moderators, and reading the reports addressed to you (RFC 0001 section 17).
//!
//! A report discloses the reported message's own key (`msg_key[n]`) and nothing else, sealed to the devices of everyone who may
//! handle reports. The moderator's device opens the report, then opens the original message from the server with that key and
//! checks the sender's device signature, the sender's certificate chain and the server's receipt itself. So what a moderator sees
//! was not taken on the reporter's word: it is the original message, verified, or it is shown as not verified, with why.
//!
//! A message a moderator could not read (it was sent for chosen people only, or before they joined) is then shown in place in the
//! channel, with a lock saying someone other than the sender made it visible and how far it can be trusted.

use std::collections::{HashMap, HashSet};

use cryptiom_core::{ChannelId, DeviceId};
use cryptiom_crypto_suite::hpke::HpkePublicKey;
use cryptiom_group_keys::ratchet::MessageKey;
use cryptiom_messaging::{EncryptedEnvelope, Inner, InnerKind, peek_header};
use cryptiom_moderation::{Report, ReportedItem, VerifyContext, verify_item};
use cryptiom_wire::{Reader, Value};

use super::*;
use crate::profile::StoredReport;

/// Reports are bundled for one guild, so their sealing uses no channel: this stands in for it.
fn no_channel() -> ChannelId {
    ChannelId::from_bytes([0; 16])
}

/// One message in a report, as a moderator sees it after checking it themselves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportItemView {
    /// Hex message id (the same id the message has in its channel).
    pub message: String,
    pub channel: String,
    pub channel_name: String,
    /// Hex account of the sender, and the name the sender gave.
    pub sender: String,
    pub sender_name: String,
    /// When the server accepted it (unix microseconds).
    pub at: i64,
    /// The message, when it could be opened with the disclosed key.
    pub text: Option<String>,
    /// Whether every check passed: the receipt, the envelope, the content signature, the sender's certificate and their key log.
    pub verified: bool,
    /// Every check by name with whether it passed and why not.
    pub checks: Vec<(String, bool, Option<String>)>,
    /// What was established, in words, when everything passed.
    pub statement: Option<String>,
}

/// A report addressed to this device, opened and checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportView {
    /// Hex report id.
    pub id: String,
    pub guild: String,
    pub guild_name: String,
    /// Hex account of the reporter, and whether their signature on the report checked out.
    pub reporter: String,
    pub reporter_name: String,
    pub reporter_verified: bool,
    pub at: i64,
    pub reason: String,
    pub note: Option<String>,
    pub reported: Vec<ReportItemView>,
    pub context: Vec<ReportItemView>,
    /// False for a report that this device could not open (it was filed for other moderators' devices).
    pub openable: bool,
}

/// A message made visible by a report: what the channel shows in place of "you do not have the key".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disclosure {
    pub text: String,
    pub name: String,
    /// Green when the original sender's signature was verified through the chain of trust, red otherwise.
    pub verified: bool,
    /// What failed, in words, when it is not verified.
    pub detail: String,
    /// Who made it visible.
    pub reporter: String,
}

#[derive(Default)]
pub(super) struct ReportState {
    views: Vec<ReportView>,
    disclosures: HashMap<String, Disclosure>,
    /// Reports already opened, so each is checked once.
    seen: HashSet<(String, String)>,
    checked: Option<Instant>,
}

use cryptiom_constants::frontend::client::client::reports::HANDLE_REPORTS;

use cryptiom_constants::frontend::client::client::reports::CHECK_EVERY;

fn devices_of(log: &cryptiom_account_keys::AccountKeyLog) -> Vec<(DeviceId, HpkePublicKey)> {
    let now = UtcMicros::now();
    log.devices()
        .filter(|d| d.revoked_at.is_none() && d.cert.expires_at > now)
        .filter_map(|d| {
            HpkePublicKey::from_bytes(&d.cert.hpke_key)
                .ok()
                .map(|pk| (d.cert.device_id, pk))
        })
        .collect()
}

/// The text and name inside a message, as far as `key` and `inner_key` open it.
fn content_of(
    inner: &Inner,
    guild: &GuildId,
    channel: &ChannelId,
    inner_key: Option<[u8; 32]>,
) -> Option<(String, String)> {
    if matches!(inner.kind, InnerKind::Message)
        && let Some(sealed) = inner.body.get(2).and_then(Value::as_bytes)
    {
        let plain = crate::restricted::open_with_key(sealed, guild, channel, inner_key?)?;
        let r = Reader::new(&plain, &[0, 1, 2, 3]).ok()?;
        return Some((
            r.text(0).ok()?.to_owned(),
            r.text(1).unwrap_or_default().chars().take(64).collect(),
        ));
    }
    let text = inner.body.get(0).and_then(Value::as_text)?.to_owned();
    Some((
        text,
        inner
            .body
            .get(1)
            .and_then(Value::as_text)
            .unwrap_or_default()
            .chars()
            .take(64)
            .collect(),
    ))
}

impl Client {
    /// Whether you may handle reports in this guild (you are sent them, and can read what they disclose).
    pub fn handles_reports(&self, guild: &GuildId) -> bool {
        self.guilds
            .iter()
            .find(|g| &g.id == guild)
            .is_some_and(|g| g.admin.my_permissions & HANDLE_REPORTS != 0)
    }

    /// The reports addressed to this device, newest first.
    pub fn reports(&self) -> &[ReportView] {
        &self.reports.views
    }

    /// The report that made this message visible to you, if one did.
    pub fn disclosure(&self, message: &str) -> Option<&Disclosure> {
        self.reports.disclosures.get(message)
    }

    /// Reports you have sent, newest first.
    pub fn sent_reports(&self) -> &[StoredReport] {
        &self.profile.sent_reports
    }

    /// Reports a message to the guild's moderators, disclosing that message (and only that message) to them.
    pub fn report_message(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        message: &str,
        reason: &str,
        note: &str,
    ) -> Result<()> {
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi)
            .channels
            .iter()
            .position(|c| &c.id == channel)
            .ok_or_else(|| local("unknown channel"))?;
        let stored = live_channel!(self, gi, ci)
            .history
            .iter()
            .find(|m| m.id == message)
            .cloned()
            .ok_or_else(|| local("that message is no longer in your history"))?;
        if stored.sender == self.my_sender_id() {
            return Err(local("that is your own message"));
        }
        if stored.webhook || stored.sealing == 2 {
            return Err(local(
                "that message was not encrypted, so the moderators can already read it",
            ));
        }
        let key: [u8; 32] = stored.msg_key.as_slice().try_into().map_err(|_| local("this device does not hold the key to that message (it was sent before this device had the channel's keys), so it cannot be shown to the moderators from here"))?;
        let inner_key: Option<[u8; 32]> = stored.inner_key.as_slice().try_into().ok();
        if !stored.readable {
            return Err(local(
                "you cannot read that message yourself, so you cannot show it to the moderators",
            ));
        }
        let sender = Self::peer_from_hex(&stored.sender)?;
        let reason = reason.trim().chars().take(100).collect::<String>();
        let note = note.trim().chars().take(2000).collect::<String>();
        let channel_name = live_channel!(self, gi, ci).name.clone();
        let (seq, reply_preview) = (
            stored.seq,
            stored.text.chars().take(120).collect::<String>(),
        );
        let guild_name = live!(self, gi).name.clone();
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let moderators: Vec<AccountRef> = state.members().filter(|a| **a != c.me.account && state.base_permissions(a).intersects(Permissions::MODERATE_REPORTS | Permissions::ADMINISTRATOR)).copied().collect();
                if moderators.is_empty() {
                    return Err(local("nobody in this server has been given the job of handling reports yet; ask an admin to give a role the \"Handle reports\" permission"));
                }
                let unknown: Vec<AccountRef> = moderators.iter().chain(std::iter::once(&sender)).filter(|a| !c.peers.knows(a) && a.issuer == c.me.account.issuer).copied().collect();
                if !unknown.is_empty() {
                    let _ = c.peers.refresh(&mut c.ident, unknown);
                }
                let (envelope, receipt) = conn.message_at(session, guild, channel, seq)?;
                let header = peek_header(&envelope).map_err(|e| ClientError::BadReply(e.message.unwrap_or_default()))?;
                let log = c.peers.log_of(&sender).ok_or_else(|| local("could not look up the sender's keys, which the moderators need to check the message"))?;
                let cert = log.device(&header.sender_device).ok_or_else(|| local("the sender's device is not on their key log"))?.cert.clone();
                let item = ReportedItem { envelope, receipt, msg_key: key, sender_cert: cert, sender_log_head: log.head(), attachments: vec![], inner_key };
                let report = Report::new(&c.me.device, c.me.account, vec![item], vec![], &reason, Some(&note).filter(|n| !n.is_empty()).map(String::as_str)).map_err(|e| local(format!("making the report: {e}")))?;
                let recipients: Vec<(DeviceId, HpkePublicKey)> = moderators.iter().filter_map(|m| c.peers.log_of(m)).flat_map(|l| devices_of(&l)).collect();
                if recipients.is_empty() {
                    return Err(local("could not find the moderators' devices to seal the report for"));
                }
                let sealed = crate::restricted::seal(guild, &no_channel(), &recipients, &Value::Bytes(report.encode()))?;
                let about: Option<[u8; 16]> = unhex::<16>(message).ok();
                conn.submit_report(session, guild, &sealed, about.as_ref().map(|m| (channel, m)))
            })
        })?;
        let sent = StoredReport {
            guild_name,
            channel_name,
            at: UtcMicros::now().as_unix_micros(),
            reason,
            note,
            message: message.to_owned(),
            sender: stored.sender.clone(),
            sender_name: stored.name.clone(),
            preview: reply_preview,
        };
        self.profile.sent_reports.insert(0, sent);
        self.profile.sent_reports.truncate(200);
        self.save()
    }

    /// Looks for reports addressed to this device in every guild where you handle reports (at most every 45 seconds unless
    /// `force`), opens and checks the new ones, and keeps what they disclose for showing messages in place.
    pub fn refresh_reports(&mut self, force: bool) -> Result<()> {
        if !force
            && self
                .reports
                .checked
                .is_some_and(|t| t.elapsed() < CHECK_EVERY)
        {
            return Ok(());
        }
        self.reports.checked = Some(Instant::now());
        let ids: Vec<GuildId> = self
            .guilds
            .iter()
            .filter(|g| g.admin.my_permissions & HANDLE_REPORTS != 0)
            .map(|g| g.id)
            .collect();
        self.reports
            .views
            .retain(|v| ids.iter().any(|g| hex(g.as_bytes()) == v.guild));
        let mut failures = vec![];
        for guild in ids {
            if let Err(e) = self.refresh_guild_reports(&guild) {
                failures.push(e.to_string());
            }
        }
        self.reports.views.sort_by_key(|v| std::cmp::Reverse(v.at));
        if failures.is_empty() {
            Ok(())
        } else {
            Err(local(format!(
                "could not look up reports: {}",
                failures.join("; ")
            )))
        }
    }

    fn refresh_guild_reports(&mut self, guild: &GuildId) -> Result<()> {
        let gi = self.index(guild)?;
        let guild_hex = hex(guild.as_bytes());
        let raw = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, _| conn.list_reports(session, guild))
        })?;
        // Reports that were dealt with (deleted) no longer count.
        let live: HashSet<String> = raw.iter().map(|r| hex(&r.id)).collect();
        self.reports
            .views
            .retain(|v| v.guild != guild_hex || live.contains(&v.id));
        self.reports
            .seen
            .retain(|(g, id)| *g != guild_hex || live.contains(id));
        for r in raw {
            let id = hex(&r.id);
            if !self.reports.seen.insert((guild_hex.clone(), id.clone())) {
                continue;
            }
            let view = self.open_report(gi, guild, &r)?;
            self.reports.views.push(view);
        }
        self.rebuild_disclosures();
        Ok(())
    }

    /// Opens one report with this device's key and checks everything it claims.
    fn open_report(
        &mut self,
        gi: usize,
        guild: &GuildId,
        raw: &crate::guild::RawReport,
    ) -> Result<ReportView> {
        let guild_hex = hex(guild.as_bytes());
        let guild_name = live!(self, gi).name.clone();
        let reporter_hex = Self::peer_hex(&raw.reporter);
        let mut view = ReportView {
            id: hex(&raw.id),
            guild: guild_hex,
            guild_name,
            reporter: reporter_hex.clone(),
            reporter_name: self.display_name(&reporter_hex),
            at: raw.at.as_unix_micros(),
            ..Default::default()
        };
        let Some(Value::Bytes(bytes)) = crate::restricted::open(
            &raw.ciphertext,
            guild,
            &no_channel(),
            &self.me.device_id(),
            &self.me.device_hpke,
        ) else {
            view.reason = "Sealed for other moderators' devices".into();
            return Ok(view);
        };
        let Ok(report) = Report::decode(&bytes) else {
            view.reason = "Damaged report".into();
            return Ok(view);
        };
        view.openable = true;
        view.reason = report.reason.clone();
        view.note = report.note.clone();
        let unknown: Vec<AccountRef> = std::iter::once(&report.reporter)
            .filter(|a| !self.peers.knows(a) && a.issuer == self.me.account.issuer)
            .copied()
            .collect();
        if !unknown.is_empty() {
            let _ = self.peers.refresh(&mut self.ident, unknown);
        }
        view.reporter_verified = report.reporter == raw.reporter
            && self
                .peers
                .device_key_for(&report.reporter, &report.reporter_device)
                .is_some_and(|k| report.verify_reporter(&k).is_ok());
        let installation = self
            .guilds
            .get(gi)
            .and_then(|g| g.conn.as_ref())
            .map(|(conn, _)| *conn.installation_key());
        for (items, out) in [
            (&report.reported, &mut view.reported),
            (&report.context, &mut view.context),
        ] {
            for item in items {
                out.push(self.check_item(gi, guild, item, installation.as_ref()));
            }
        }
        Ok(view)
    }

    /// Opens one reported message from the server's own copy, using the disclosed key, and runs every check on it.
    fn check_item(
        &mut self,
        gi: usize,
        guild: &GuildId,
        item: &ReportedItem,
        installation: Option<&cryptiom_crypto_suite::sign::VerifyingKey>,
    ) -> ReportItemView {
        let mut out = ReportItemView::default();
        let header = peek_header(&item.envelope).ok();
        let sender = item.sender_cert.account;
        let sender_hex = Self::peer_hex(&sender);
        out.sender = sender_hex.clone();
        out.sender_name = self.display_name(&sender_hex);
        out.at = item.receipt.server_accepted_at.as_unix_micros();
        out.message = hex(item.receipt.message_id.as_bytes());
        let channel = header.as_ref().map_or_else(no_channel, |h| h.channel_id);
        out.channel = hex(channel.as_bytes());
        out.channel_name = self
            .guilds
            .get(gi)
            .and_then(|g| g.channels.iter().find(|c| c.id == channel))
            .map(|c| c.name.clone())
            .unwrap_or_default();
        if !self.peers.knows(&sender) && sender.issuer == self.me.account.issuer {
            let _ = self.peers.refresh(&mut self.ident, [sender]);
        }
        // What the moderator can be sure of comes from the checks run here, never from what the reporter says.
        let mut checks: Vec<(String, bool, Option<String>)> = vec![];
        let mut all_ok = true;
        match (self.peers.log_of(&sender), installation) {
            (Some(log), Some(key)) => {
                let v = verify_item(item, &VerifyContext { installation_key: key, sender_log: &log });
                all_ok = v.passed();
                checks = v.checks.iter().map(|c| (c.name.to_owned(), c.ok, c.detail.clone())).collect();
                out.statement = v.statement;
            }
            _ => checks.push(("sender-key-log".into(), false, Some("could not fetch the sender's key log, so their certificate could not be checked".into()))),
        }
        // Even when a check failed, show what the disclosed key opens, marked as not verified: a moderator can still judge it.
        if let (Some(h), Ok(sender_key)) = (&header, item.sender_cert.verifying_key())
            && let Ok(env) = EncryptedEnvelope::decode(&item.envelope)
            && let Ok(inner) = env.open(
                &MessageKey::from_bytes(h.key.map_or(0, |k| k.n), item.msg_key),
                &sender_key,
            )
            && let Some((text, name)) = content_of(&inner, guild, &channel, item.inner_key)
        {
            out.text = Some(text);
            if out.sender_name.is_empty() {
                out.sender_name = name;
            }
        } else if out.text.is_none() {
            all_ok = false;
        }
        out.verified = all_ok && out.text.is_some();
        out.checks = checks;
        out
    }

    /// Recomputes which channel messages a report has made visible.
    fn rebuild_disclosures(&mut self) {
        let mut map = HashMap::new();
        for v in self.reports.views.iter().filter(|v| v.openable) {
            for item in v.reported.iter().chain(v.context.iter()) {
                let Some(text) = &item.text else { continue };
                let failed: Vec<String> = item
                    .checks
                    .iter()
                    .filter(|c| !c.1)
                    .map(|c| {
                        c.2.as_ref()
                            .map_or_else(|| c.0.clone(), |d| format!("{}: {d}", c.0))
                    })
                    .collect();
                let detail = if item.verified {
                    String::new()
                } else if failed.is_empty() {
                    "the message could not be fully checked".to_owned()
                } else {
                    failed.join("; ")
                };
                map.insert(
                    item.message.clone(),
                    Disclosure {
                        text: text.clone(),
                        name: item.sender_name.clone(),
                        verified: item.verified,
                        detail,
                        reporter: v.reporter_name.clone(),
                    },
                );
            }
        }
        self.reports.disclosures = map;
    }

    /// Removes a report that has been dealt with.
    pub fn dismiss_report(&mut self, guild: &GuildId, report: &str) -> Result<()> {
        let gi = self.index(guild)?;
        let id: [u8; 16] = unhex(report)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, _| {
                conn.delete_report(session, guild, &id)
            })
        })?;
        self.reports.views.retain(|v| v.id != report);
        self.reports.seen.retain(|(_, id)| id != report);
        self.rebuild_disclosures();
        Ok(())
    }
}
