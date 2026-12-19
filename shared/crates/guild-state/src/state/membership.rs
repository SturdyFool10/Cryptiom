//! Admitting, re-homing and removing members.

use super::*;

impl GuildState {
    pub(super) fn admit(&mut self, who: AccountRef, invite: Option<InviteId>, by: AccountRef, ev: &GuildEvent) {
        let roles: BTreeSet<RoleId> = invite
            .and_then(|id| self.invites.get(&id))
            .map(|r| r.invite.roles.iter().copied().filter(|id| self.roles.contains_key(id)).collect())
            .unwrap_or_default();
        // Everyone who comes in gets the roles marked as default, as well as any the invite carries.
        let mut roles = roles;
        roles.extend(self.roles.values().filter(|r| r.is_default()).map(|r| r.id));
        self.members.insert(who, roles);
        if let Some(r) = invite.and_then(|id| self.invites.get_mut(&id)) {
            r.uses += 1;
        }
        self.pending.retain(|(a, _)| *a != who);
        self.answers.remove(&who);
        self.answer_wraps.remove(&who);
        self.admissions.push(AdmissionRecord { account: who, invite, admitted_by: by, seq: ev.seq, at: ev.client_sent_at });
    }

    /// Everything that was `from`'s becomes `to`'s: membership with its roles, nickname, grants, overwrites, authorship, interest.
    pub(super) fn rehome(&mut self, from: &AccountRef, to: &AccountRef) {
        let swap = |a: &mut AccountRef| {
            if a == from {
                *a = *to;
            }
        };
        fn rekey<V>(m: &mut BTreeMap<AccountRef, V>, from: &AccountRef, to: &AccountRef) {
            if let Some(v) = m.remove(from) {
                m.insert(*to, v);
            }
        }
        swap(&mut self.owner);
        rekey(&mut self.members, from, to);
        rekey(&mut self.answers, from, to);
        rekey(&mut self.answer_wraps, from, to);
        rekey(&mut self.nicknames, from, to);
        rekey(&mut self.personas, from, to);
        rekey(&mut self.timed, from, to);
        rekey(&mut self.pins, from, to);
        self.pending = std::mem::take(&mut self.pending).into_iter().map(|(mut a, i)| (if a == *from { a = *to; a } else { a }, i)).collect();
        for (_, by) in self.events.values_mut() {
            swap(by);
        }
        for (_, by) in self.expressions.values_mut() {
            swap(by);
        }
        for people in self.interest.values_mut() {
            if people.remove(from) {
                people.insert(*to);
            }
        }
        for grants in self.timed.values_mut() {
            grants.iter_mut().for_each(|g| swap(&mut g.by));
        }
        for ch in self.channels.values_mut() {
            for o in &mut ch.overwrites {
                if o.target == OverwriteTarget::Member(*from) {
                    o.target = OverwriteTarget::Member(*to);
                }
            }
        }
        for rec in &mut self.admissions {
            swap(&mut rec.account);
            swap(&mut rec.admitted_by);
        }
        for w in self.webhooks.values_mut() {
            swap(&mut w.created_by);
        }
        for s in self.shards.values_mut() {
            swap(&mut s.committed_by);
        }
        self.moved.insert(*from, *to);
    }

    pub(super) fn remove_member(&mut self, who: &AccountRef) {
        self.members.remove(who);
        self.personas.remove(who);
        self.timed.remove(who);
        self.pending.retain(|(a, _)| a != who);
        self.answers.remove(who);
        self.answer_wraps.remove(who);
        self.nicknames.remove(who);
        for people in self.interest.values_mut() {
            people.remove(who);
        }
    }

    /// An invite works only while it is unrevoked, unexpired, under `max_uses`, and its issuer is still
    /// a member who may create invites. (An ex-admin's old invites stop working when they lose the power.)
    pub(super) fn check_invite_usable(&self, rec: &InviteRecord, at: UtcMicros) -> Result<(), GuildError> {
        if rec.revoked {
            return Err(GuildError::InvalidInvite("revoked"));
        }
        if rec.invite.is_expired(at) {
            return Err(GuildError::InvalidInvite("expired"));
        }
        if rec.invite.max_uses != 0 && rec.uses >= rec.invite.max_uses {
            return Err(GuildError::InvalidInvite("no uses left"));
        }
        let issuer = &self.resolve(&rec.invite.issuer);
        if !self.members.contains_key(issuer) || !self.base_permissions(issuer).contains(Permissions::CREATE_INVITE) {
            return Err(GuildError::InvalidInvite("issuer can no longer create invites"));
        }
        Ok(())
    }
}
