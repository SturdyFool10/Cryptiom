//! Events planned and expressions added.

use super::*;

impl GuildState {
    /// Applies the event if it is one of these kinds (after the checks every event passes); says whether it was.
    #[allow(unused_variables)]
    pub(in crate::state) fn apply_content(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys, author: AccountRef) -> Result<bool, GuildError> {
        match &ev.body {
            EventBody::EventUpsert { event } => self.apply_event_upsert(event, author)?,
            EventBody::ExpressionUpsert { expression } => self.apply_expression_upsert(expression, author)?,
            EventBody::ExpressionDelete { expression_id } => self.apply_expression_delete(expression_id, author)?,
            EventBody::EventDelete { event_id } => self.apply_event_delete(event_id, author)?,
            EventBody::EventInterest { event_id, interested } => self.apply_event_interest(event_id, interested, author)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The effect of a `EventUpsert` event, once the checks every event passes are done.
    fn apply_event_upsert(&mut self, event: &ScheduledEvent, author: AccountRef) -> Result<(), GuildError> {
        let held = self.base_permissions(&author);
        if event.title.trim().is_empty() || event.title.chars().count() > MAX_EVENT_TITLE || event.description.chars().count() > MAX_EVENT_DESCRIPTION {
            return Err(GuildError::Conflict("an event has a title and a short description"));
        }
        if event.channel.is_some_and(|c| !self.channels.get(&c).is_some_and(|ch| ch.kind.carries_messages())) {
            return Err(GuildError::NotFound("channel"));
        }
        if event.ends_at.as_unix_micros() != 0 && event.ends_at <= event.starts_at {
            return Err(GuildError::Conflict("an event ends after it starts"));
        }
        match self.events.get(&event.id) {
            Some((_, creator)) => {
                if !(held.contains(Permissions::MANAGE_EVENTS) || (*creator == author && held.contains(Permissions::CREATE_EVENTS))) {
                    return Err(GuildError::MissingPermission(Permissions::MANAGE_EVENTS));
                }
            }
            None => {
                if !held.intersects(Permissions::CREATE_EVENTS | Permissions::MANAGE_EVENTS) {
                    return Err(GuildError::MissingPermission(Permissions::CREATE_EVENTS));
                }
                if self.events.len() >= MAX_EVENTS {
                    return Err(GuildError::Conflict("too many events: delete some first"));
                }
            }
        }
        let creator = self.events.get(&event.id).map_or(author, |(_, c)| *c);
        self.events.insert(event.id, (event.clone(), creator));
        Ok(())
    }

    /// The effect of a `ExpressionUpsert` event, once the checks every event passes are done.
    fn apply_expression_upsert(&mut self, expression: &Expression, author: AccountRef) -> Result<(), GuildError> {
        let held = self.base_permissions(&author);
        if !Expression::valid_name(&expression.name) || !Expression::valid_media(expression.kind, &expression.media_type) || expression.size == 0 {
            return Err(GuildError::Conflict("an emoji or sound has a name of 2 to 32 letters, digits or underscores, a fitting file type and a file"));
        }
        if self.expressions.values().any(|(e, _)| e.id != expression.id && e.kind == expression.kind && e.name.eq_ignore_ascii_case(&expression.name)) {
            return Err(GuildError::Conflict("another emoji or sound already has that name"));
        }
        match self.expressions.get(&expression.id) {
            Some((old, creator)) => {
                if old.kind != expression.kind {
                    return Err(GuildError::Conflict("an emoji cannot become a sound"));
                }
                if !(held.contains(Permissions::MANAGE_EXPRESSIONS) || (*creator == author && held.contains(Permissions::CREATE_EXPRESSIONS))) {
                    return Err(GuildError::MissingPermission(Permissions::MANAGE_EXPRESSIONS));
                }
            }
            None => {
                if !held.intersects(Permissions::CREATE_EXPRESSIONS | Permissions::MANAGE_EXPRESSIONS) {
                    return Err(GuildError::MissingPermission(Permissions::CREATE_EXPRESSIONS));
                }
            }
        }
        let creator = self.expressions.get(&expression.id).map_or(author, |(_, c)| *c);
        self.expressions.insert(expression.id, (expression.clone(), creator));
        Ok(())
    }

    /// The effect of a `ExpressionDelete` event, once the checks every event passes are done.
    fn apply_expression_delete(&mut self, expression_id: &ExpressionId, author: AccountRef) -> Result<(), GuildError> {
        let (_, creator) = self.expressions.get(expression_id).ok_or(GuildError::NotFound("expression"))?;
        if *creator != author || !self.base_permissions(&author).contains(Permissions::CREATE_EXPRESSIONS) {
            self.require(&author, Permissions::MANAGE_EXPRESSIONS)?;
        }
        self.expressions.remove(expression_id);
        Ok(())
    }

    /// The effect of a `EventDelete` event, once the checks every event passes are done.
    fn apply_event_delete(&mut self, event_id: &EventId, author: AccountRef) -> Result<(), GuildError> {
        let (_, creator) = self.events.get(event_id).ok_or(GuildError::NotFound("event"))?;
        if *creator != author {
            self.require(&author, Permissions::MANAGE_EVENTS)?;
        }
        self.events.remove(event_id);
        self.interest.remove(event_id);
        Ok(())
    }

    /// The effect of a `EventInterest` event, once the checks every event passes are done.
    fn apply_event_interest(&mut self, event_id: &EventId, interested: &bool, author: AccountRef) -> Result<(), GuildError> {
        if !self.events.contains_key(event_id) {
            return Err(GuildError::NotFound("event"));
        }
        let people = self.interest.entry(*event_id).or_default();
        if *interested {
            people.insert(author);
        } else {
            people.remove(&author);
        }
        Ok(())
    }
}
