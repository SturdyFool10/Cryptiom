//! Planned events: the list of a server's events with who is interested, and the form to plan or change one.

use client_model::app::{GuildSnap, date_time, parse_date_time, perm};

use super::*;

impl ClientView {
    pub(super) fn events_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
        // Over events are not listed: ones with an end that has passed, or without one that began more than a day ago.
        let live: Vec<_> = g.events.iter().filter(|e| if e.ends_at != 0 { e.ends_at > now } else { e.starts_at + 86_400_000_000 > now }).cloned().collect();
        if live.is_empty() {
            ui.text("Nothing is planned.", &text(t, 13, true));
        }
        for e in &live {
            let _card = ui.element(&ElementDesc::new().id(format!("event.{}", e.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(4).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)));
            ui.text(&e.title, &text(t, 15, false));
            let when = if e.ends_at != 0 { format!("{}  to  {}", date_time(e.starts_at), date_time(e.ends_at)) } else { date_time(e.starts_at) };
            ui.text(&when, &TextStyle { color: c(t.accent), font_size: 13, ..TextStyle::default() });
            match &e.place {
                Some(place) => ui.text(&format!("Where: {place}"), &text(t, 13, false)),
                None => ui.text("Where: not shared with you (it is sent, encrypted, to the channel it was planned in)", &text(t, 12, true)),
            }
            if !e.description.is_empty() {
                ui.text(&e.description, &text(t, 13, false));
            }
            ui.text(&format!("{} interested  -  planned by {}", e.interested, e.creator), &text(t, 12, true));
            let _row = ui.element(&ElementDesc::new().id(format!("event.{}.buttons", e.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, &format!("event.interest.{}", e.id), if e.i_am_interested { "Interested" } else { "I'm interested" }, e.i_am_interested) {
                self.cmd(Command::EventInterest { guild: g.id.clone(), id: e.id.clone(), interested: !e.i_am_interested });
            }
            if e.can_edit {
                if button(ui, t, &format!("event.edit.{}", e.id), "Edit", false) {
                    self.forms.event_edit = Some(e.id.clone());
                    self.set_field("form.event.title", &e.title);
                    self.set_field("form.event.description", &e.description);
                    self.set_field("form.event.starts", date_time(e.starts_at).trim_end_matches(" UTC"));
                    self.set_field("form.event.ends", &if e.ends_at == 0 { String::new() } else { date_time(e.ends_at).trim_end_matches(" UTC").to_owned() });
                    self.set_field("form.event.place", e.place.as_deref().unwrap_or(""));
                }
                if button(ui, t, &format!("event.cancel.{}", e.id), "Cancel event", false) {
                    self.cmd(Command::DeleteEvent { guild: g.id.clone(), id: e.id.clone() });
                }
            }
        }
        if !g.can(perm::CREATE_EVENTS) && !g.can(perm::MANAGE_EVENTS) {
            return;
        }
        ui.text(if self.forms.event_edit.is_some() { "Change event" } else { "Plan an event" }, &text(t, 15, false));
        self.field(ui, t, "form.event.title", "Title", false);
        self.field(ui, t, "form.event.starts", "Starts, in your time zone, like 2026-12-01 19:30", false);
        self.field(ui, t, "form.event.ends", "Ends (optional)", false);
        self.field(ui, t, "form.event.place", "Where (a place or a link; only the current channel's members are told, encrypted)", false);
        self.field(ui, t, "form.event.description", "What it is about (optional)", false);
        let _row = ui.element(&ElementDesc::new().id("event.save.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
        if button(ui, t, "event.save", if self.forms.event_edit.is_some() { "Save changes" } else { "Plan event" }, true) {
            let title = self.value("form.event.title");
            let (starts, ends) = (parse_date_time(&self.value("form.event.starts")), self.value("form.event.ends"));
            let ends = if ends.trim().is_empty() { Some(0) } else { parse_date_time(&ends) };
            match (title.trim().is_empty(), starts, ends) {
                (true, ..) => self.error = Some("Give the event a title.".into()),
                (_, None, _) => self.error = Some("Write when it starts as year-month-day hour:minute, like 2026-12-01 19:30.".into()),
                (_, _, None) => self.error = Some("Write when it ends the same way, or leave it empty.".into()),
                (false, Some(starts_at), Some(ends_at)) => {
                    self.error = None;
                    let (id, description, place) = (self.forms.event_edit.take(), self.value("form.event.description"), self.value("form.event.place"));
                    // The place goes to the channel you are looking at (or the server's first one), and only its members can read it.
                    let channel = self.selected.as_ref().filter(|(sg, _)| *sg == g.id).map(|(_, ch)| ch.clone()).or_else(|| g.channels.iter().find(|c| !c.voice).map(|c| c.id.clone()));
                    self.cmd(Command::SaveEvent { guild: g.id.clone(), id, title, description, starts_at, ends_at, place, channel });
                    for f in ["title", "starts", "ends", "place", "description"] {
                        self.clear(&format!("form.event.{f}"));
                    }
                }
            }
        }
        if self.forms.event_edit.is_some() && button(ui, t, "event.stop", "Stop editing", false) {
            self.forms.event_edit = None;
            for f in ["title", "starts", "ends", "place", "description"] {
                self.clear(&format!("form.event.{f}"));
            }
        }
    }
}
