//! Events about invites, webhooks and applications.

use super::*;

impl GuildState {
    /// Applies the event if it is one of these kinds (after the checks every event passes); says whether it was.
    #[allow(unused_variables)]
    pub(in crate::state) fn apply_invites(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys, author: AccountRef) -> Result<bool, GuildError> {
        match &ev.body {
            EventBody::InviteCreate { invite } => self.apply_invite_create(invite, author, ev, keys)?,
            EventBody::InviteRevoke { invite_id } => self.apply_invite_revoke(invite_id, author)?,
            EventBody::WebhookCreate { webhook } => self.apply_webhook_create(webhook, author)?,
            EventBody::WebhookRevoke { webhook_id } => self.apply_webhook_revoke(webhook_id, author)?,
            EventBody::JoinRequest { invite_id, answers, wraps, .. } => self.apply_join_request(invite_id, answers, wraps, author, ev)?,
            EventBody::ApplicationForm { questions } => self.apply_application_form(questions, author)?,
            EventBody::JoinReject { target } => self.apply_join_reject(target, author)?,
            EventBody::Admission { invite_id, secret } => self.apply_admission(invite_id, secret, author, ev)?,
            EventBody::AdmissionApprove { target, invite_id } => self.apply_admission_approve(target, invite_id, author, ev)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The effect of a `InviteCreate` event, once the checks every event passes are done.
    fn apply_invite_create(&mut self, invite: &Box<Invite>, author: AccountRef, ev: &GuildEvent, keys: &dyn DeviceKeys) -> Result<(), GuildError> {
        self.require(&author, Permissions::CREATE_INVITE)?;
        if invite.issuer != author || invite.issuer_device != ev.device || invite.guild_id != self.guild_id {
            return Err(GuildError::InvalidInvite("issuer or guild does not match the event"));
        }
        if self.invites.contains_key(&invite.invite_id) {
            return Err(GuildError::InvalidInvite("duplicate invite id"));
        }
        if invite.expires_at <= ev.client_sent_at {
            return Err(GuildError::InvalidInvite("already expired"));
        }
        match keys.device_key(&author, &ev.device) {
            Some(key) => invite.verify_signature(&key).map_err(|_| GuildError::InvalidInvite("bad invite signature"))?,
            None if keys.trusts_unknown() => {}
            None => return Err(GuildError::UnknownDevice),
        }
        for id in &invite.roles {
            let role = self.roles.get(id).ok_or(GuildError::InvalidInvite("unknown role"))?;
            self.check_grantable_role(&author, role)?;
        }
        self.invites.insert(invite.invite_id, InviteRecord { invite: (**invite).clone(), revoked: false, uses: 0 });
        Ok(())
    }

    /// The effect of a `InviteRevoke` event, once the checks every event passes are done.
    fn apply_invite_revoke(&mut self, invite_id: &InviteId, author: AccountRef) -> Result<(), GuildError> {
        let rec = self.invites.get(invite_id).ok_or(GuildError::NotFound("invite"))?;
        if self.resolve(&rec.invite.issuer) != author {
            self.require(&author, Permissions::MANAGE_GUILD)?;
        }
        if let Some(rec) = self.invites.get_mut(invite_id) {
            rec.revoked = true;
        }
        Ok(())
    }

    /// The effect of a `WebhookCreate` event, once the checks every event passes are done.
    fn apply_webhook_create(&mut self, webhook: &Webhook, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::MANAGE_WEBHOOKS)?;
        if self.webhooks.contains_key(&webhook.id) {
            return Err(GuildError::Conflict("duplicate webhook id"));
        }
        if !self.channels.get(&webhook.channel_id).is_some_and(|c| c.kind.carries_messages()) {
            return Err(GuildError::Conflict("a webhook posts into a text channel"));
        }
        self.webhooks.insert(webhook.id, WebhookRecord { webhook: webhook.clone(), created_by: author, revoked: false });
        Ok(())
    }

    /// The effect of a `WebhookRevoke` event, once the checks every event passes are done.
    fn apply_webhook_revoke(&mut self, webhook_id: &WebhookId, author: AccountRef) -> Result<(), GuildError> {
        let rec = self.webhooks.get(webhook_id).ok_or(GuildError::NotFound("webhook"))?;
        if rec.created_by != author {
            self.require(&author, Permissions::MANAGE_WEBHOOKS)?;
        }
        if let Some(rec) = self.webhooks.get_mut(webhook_id) {
            rec.revoked = true;
        }
        Ok(())
    }

    /// The effect of a `JoinRequest` event, once the checks every event passes are done.
    fn apply_join_request(&mut self, invite_id: &InviteId, answers: &Vec<String>, wraps: &Vec<NameWrap>, author: AccountRef, ev: &GuildEvent) -> Result<(), GuildError> {
        let rec = self.invites.get(invite_id).ok_or(GuildError::NotFound("invite"))?;
        self.check_invite_usable(rec, ev.client_sent_at)?;
        if answers.len() != self.questions.len() || answers.iter().any(|a| a.len() > MAX_ANSWER_BYTES) {
            return Err(GuildError::Conflict("an application answers every question, briefly"));
        }
        // One application at a time: a new one replaces the old.
        self.pending.retain(|(a, _)| *a != author);
        self.pending.insert((author, *invite_id));
        if wraps.len() > MAX_NAME_WRAPS || wraps.iter().any(|w| !self.members.contains_key(&w.account)) {
            return Err(GuildError::Conflict("answers are sealed to members, as many as one event carries"));
        }
        self.answers.insert(author, answers.clone());
        if wraps.is_empty() {
            self.answer_wraps.remove(&author);
        } else {
            self.answer_wraps.insert(author, wraps.clone());
        }
        Ok(())
    }

    /// The effect of a `ApplicationForm` event, once the checks every event passes are done.
    fn apply_application_form(&mut self, questions: &Vec<String>, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::MANAGE_GUILD)?;
        if questions.len() > MAX_QUESTIONS || questions.iter().any(|q| q.is_empty() || q.len() > MAX_QUESTION_BYTES) {
            return Err(GuildError::Conflict("up to ten questions, each short"));
        }
        self.questions = questions.clone();
        Ok(())
    }

    /// The effect of a `JoinReject` event, once the checks every event passes are done.
    fn apply_join_reject(&mut self, target: &AccountRef, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::ADMIT_MEMBERS)?;
        if !self.pending.iter().any(|(a, _)| a == target) {
            return Err(GuildError::NotFound("join request"));
        }
        self.pending.retain(|(a, _)| a != target);
        self.answers.remove(target);
        self.answer_wraps.remove(target);
        Ok(())
    }

    /// The effect of a `Admission` event, once the checks every event passes are done.
    fn apply_admission(&mut self, invite_id: &InviteId, secret: &[u8; 32], author: AccountRef, ev: &GuildEvent) -> Result<(), GuildError> {
        let rec = self.invites.get(invite_id).ok_or(GuildError::NotFound("invite"))?;
        self.check_invite_usable(rec, ev.client_sent_at)?;
        if rec.invite.requires_approval {
            return Err(GuildError::InvalidInvite("this invite needs an admission_approve"));
        }
        rec.invite.check_secret(&InviteSecret(*secret)).map_err(|_| GuildError::InvalidInvite("wrong secret"))?;
        self.admit(author, Some(*invite_id), author, ev);
        Ok(())
    }

    /// The effect of a `AdmissionApprove` event, once the checks every event passes are done.
    fn apply_admission_approve(&mut self, target: &AccountRef, invite_id: &Option<InviteId>, author: AccountRef, ev: &GuildEvent) -> Result<(), GuildError> {
        self.require(&author, Permissions::ADMIT_MEMBERS)?;
        if self.members.contains_key(target) {
            return Err(GuildError::AlreadyMember);
        }
        if self.banned.contains(target) {
            return Err(GuildError::Banned);
        }
        if let Some(id) = invite_id {
            let rec = self.invites.get(id).ok_or(GuildError::NotFound("invite"))?;
            self.check_invite_usable(rec, ev.client_sent_at)?;
            if !self.pending.contains(&(*target, *id)) {
                return Err(GuildError::NotFound("join request"));
            }
        }
        self.admit(*target, *invite_id, author, ev);
        Ok(())
    }
}
