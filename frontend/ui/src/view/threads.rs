//! Threads and polls: the thread window, the poll form, and how a poll is drawn inside a message.

use cryptiom_client_model::app::{GuildSnap, MessageSnap, perm};

use super::typography::OptionKind;
use super::*;

/// How long a new poll takes votes, as the form offers (seconds; 0 is until closed by nobody: never).
pub(super) const POLL_LENGTHS: [(&str, u64); 4] = [("Never closes", 0), ("1 hour", 3600), ("1 day", 86_400), ("1 week", 604_800)];
/// Options the form has room for (the most a poll holds is ten).
pub(super) const POLL_FIELDS: usize = 6;

impl ClientView {
    /// A poll under its question: each option with a bar of the votes it has. Clicking one votes (and clicking yours again takes it back).
    pub(super) fn poll_view(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap, gid: &str, cid: &str) {
        let Some(p) = &m.poll else { return };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
        let closed = p.ends_at != 0 && now > p.ends_at;
        let most = p.options.iter().map(|o| o.votes).max().unwrap_or(0).max(1);
        let _box = ui.element(&ElementDesc::new().id(format!("poll.{i}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(6).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)));
        for (k, o) in p.options.iter().enumerate() {
            let id = format!("poll.{i}.{k}");
            let hot = ui.hovered(&id) && !closed;
            {
                let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(32.0)).direction(Direction::LeftToRight).padding(Padding::symmetric(10, 0)).child_gap(8).corner_radius(CornerRadius::all(6.0)).background(c(if hot { t.hover } else { t.surface })).border(Border::all(c(if o.mine { t.accent } else { t.divider }), if o.mine { 2 } else { 1 })).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(if closed { sturdy::ui::Cursor::Default } else { HAND }));
                {
                    // The bar behind the words: as wide as this option's share of the most-voted one.
                    let _bar = ui.element(&ElementDesc::new().id(format!("{id}.bar")).width(Sizing::Fixed(6.0 + 90.0 * o.votes as f32 / most as f32)).height(Sizing::Fixed(6.0)).corner_radius(CornerRadius::all(3.0)).background(c(if o.mine { t.accent } else { t.text_muted })));
                }
                {
                    let _label = ui.element(&ElementDesc::new().id(format!("{id}.label")).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                    ui.text(&o.text, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 14, false) });
                }
                ui.text(&format!("{}", o.votes), &text(t, 13, true));
            }
            if !closed && ui.clicked(&id) {
                let mut choices: Vec<u32> = p.options.iter().enumerate().filter(|(j, q)| q.mine && *j != k).map(|(j, _)| j as u32).collect();
                if p.multi {
                    if !o.mine {
                        choices.push(k as u32);
                    }
                } else {
                    choices.clear();
                    if !o.mine {
                        choices.push(k as u32);
                    }
                }
                self.cmd(Command::Vote { guild: gid.to_owned(), channel: cid.to_owned(), poll: m.id.clone(), choices });
            }
        }
        let how = if p.multi { "Pick any" } else { "Pick one" };
        let when = if p.ends_at == 0 { String::new() } else if closed { "  -  closed".to_owned() } else { format!("  -  closes in {}", cryptiom_client_model::app::duration_words((p.ends_at - now) / 1_000_000)) };
        ui.text(&format!("{how}  -  {} {}{when}", p.voters, if p.voters == 1 { "vote" } else { "votes" }), &text(t, 12, true));
    }

    /// "N replies" under a message that has a thread: opens it.
    pub(super) fn thread_chip(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap, gid: &str, cid: &str) {
        if m.thread_replies == 0 {
            return;
        }
        let id = format!("thread.chip.{i}");
        let hot = ui.hovered(&id);
        {
            let _chip = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fit).height(Sizing::Fixed(26.0)).padding(Padding::symmetric(10, 0)).corner_radius(CornerRadius::all(13.0)).background(c(if hot { t.hover } else { t.raised })).align(ChildAlignment::center()).cursor(HAND));
            ui.text(&format!("{} {}", m.thread_replies, if m.thread_replies == 1 { "reply" } else { "replies" }), &TextStyle { color: c(t.accent), font_size: 13, ..TextStyle::default() });
        }
        if ui.clicked(&id) {
            self.open_thread(gid, cid, &m.id);
        }
    }

    pub(super) fn open_thread(&mut self, guild: &str, channel: &str, root: &str) {
        self.form = Some(Form::Thread { guild: guild.to_owned(), channel: channel.to_owned(), root: root.to_owned() });
        self.set_field("form.thread", "");
        self.set_field("form.thread.name", "");
        self.thread_members_for = None;
    }

    /// A row with a check box for each member of the guild (not you), kept in `chosen`.
    fn member_choices(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, id: &str, skip: &[String], chosen: &mut HashSet<String>) {
        for m in g.members.iter().filter(|m| !m.is_me && !skip.contains(&m.account)) {
            let on = chosen.contains(&m.account);
            if self.option_row(ui, t, &format!("{id}.{}", m.account), (&m.name, None), on, OptionKind::Checkbox) {
                if on {
                    chosen.remove(&m.account);
                } else {
                    chosen.insert(m.account.clone());
                }
            }
        }
    }

    /// The thread window: the message it hangs from, what has been said under it, and a box to say more.
    pub(super) fn thread_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(Form::Thread { guild, channel, root }) = &self.form else { return };
        let (guild, channel, root) = (guild.clone(), channel.clone(), root.clone());
        let Some(g) = self.snapshot.guild(&guild).cloned() else { return };
        let Some(ch) = g.channels.iter().find(|c| c.id == channel).cloned() else { return };
        let info = ch.threads.iter().find(|th| th.id == root).cloned();
        let origin = ch.messages.iter().find(|m| m.id == root).cloned();
        if info.is_none() && origin.is_none() && !ch.messages.is_empty() && !ch.thread_messages.iter().any(|m| m.thread == root) {
            // A new thread under a message that is gone, or a private one this device cannot read.
            ui.text("That thread is not here.", &text(t, 14, true));
            return;
        }
        if let Some(th) = &info {
            ui.text(&format!("{}{}", th.name, if th.private { "  (private)" } else { "" }), &text(t, 17, false));
            if th.archived {
                ui.text("Put away: its owner or a moderator can open it again.", &text(t, 12, true));
            }
        }
        if let Some(first) = &origin {
            let _origin = ui.element(&ElementDesc::new().id("thread.root".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(2).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)));
            ui.text(&first.name, &TextStyle { color: c(self.person_color(&first.sender)), font_size: 14, ..TextStyle::default() });
            ui.text(&first.text, &text(t, 14, false));
        }
        let replies: Vec<MessageSnap> = ch.thread_messages.iter().filter(|m| m.thread == root).cloned().collect();
        if replies.is_empty() {
            ui.text("No replies yet. Start the thread below.", &text(t, 13, true));
        }
        for (k, m) in replies.iter().enumerate() {
            let _row = ui.element(&ElementDesc::new().id(format!("thread.reply.{k}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::symmetric(4, 2)));
            ui.text(&format!("{}  {}", m.name, clock(m.at_micros)), &TextStyle { color: c(self.person_color(&m.sender)), font_size: 13, ..TextStyle::default() });
            ui.text(&m.text, &text(t, 14, false));
        }
        let writable = g.can(perm::SEND_IN_THREADS) && info.as_ref().map_or(g.can(perm::CREATE_PUBLIC_THREADS) || !replies.is_empty(), |th| !th.archived || th.can_manage);
        if writable {
            let sent = self.field(ui, t, "form.thread", "Write in this thread", false);
            if sent || button(ui, t, "thread.send", "Send", true) {
                let text = self.value("form.thread");
                if !text.trim().is_empty() {
                    self.cmd(Command::SendInThread { guild: guild.clone(), channel: channel.clone(), root: root.clone(), text });
                    self.clear("form.thread");
                }
            }
        } else {
            ui.text("You may not write in this thread.", &text(t, 13, true));
        }
        // Naming it, putting it away, and (for a private one) choosing who is in it.
        match &info {
            None if origin.as_ref().is_some_and(|o| o.mine) && g.can(perm::CREATE_PUBLIC_THREADS) || (origin.is_some() && g.can(perm::MANAGE_THREADS)) => {
                ui.text("Name this thread", &text(t, 12, true));
                self.field(ui, t, "form.thread.name", "A name", false);
                if button(ui, t, "thread.name", "Name it", false) {
                    let name = self.value("form.thread.name");
                    if !name.trim().is_empty() {
                        self.cmd(Command::CreateThread { guild: guild.clone(), channel: channel.clone(), name, private: false, members: Vec::new(), root: Some(root.clone()) });
                    }
                }
            }
            Some(th) if th.can_manage => {
                if !self.fields.contains_key("form.thread.name") || self.thread_members_for.as_deref() != Some(root.as_str()) {
                    self.set_field("form.thread.name", &th.name);
                    self.thread_members = th.members.iter().cloned().collect();
                    self.thread_members_for = Some(root.clone());
                }
                ui.text("Manage this thread", &text(t, 12, true));
                self.field(ui, t, "form.thread.name", "Name", false);
                let _row = ui.element(&ElementDesc::new().id("thread.manage".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
                if button(ui, t, "thread.rename", "Rename", false) {
                    let name = self.value("form.thread.name");
                    if !name.trim().is_empty() {
                        self.cmd(Command::UpdateThread { guild: guild.clone(), channel: channel.clone(), thread: root.clone(), name: Some(name), archived: None, members: None });
                    }
                }
                if button(ui, t, "thread.archive", if th.archived { "Open again" } else { "Put away" }, false) {
                    self.cmd(Command::UpdateThread { guild: guild.clone(), channel: channel.clone(), thread: root.clone(), name: None, archived: Some(!th.archived), members: None });
                }
                drop(_row);
                if th.private {
                    ui.text("Who is in it", &text(t, 12, true));
                    let mut chosen = std::mem::take(&mut self.thread_members);
                    self.member_choices(ui, t, &g, "thread.member", std::slice::from_ref(&th.owner), &mut chosen);
                    self.thread_members = chosen;
                    if button(ui, t, "thread.members", "Save members", false) {
                        let members: Vec<String> = self.thread_members.iter().cloned().collect();
                        self.cmd(Command::UpdateThread { guild, channel, thread: root, name: None, archived: None, members: Some(members) });
                    }
                }
            }
            _ => {}
        }
    }

    /// The channel's threads: each with its replies, to open; and a way to start a private one.
    pub(super) fn threads_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(Form::Threads { guild, channel }) = &self.form else { return };
        let (guild, channel) = (guild.clone(), channel.clone());
        let Some(g) = self.snapshot.guild(&guild).cloned() else { return };
        let Some(ch) = g.channels.iter().find(|c| c.id == channel).cloned() else { return };
        if (g.can(perm::CREATE_PRIVATE_THREADS) || g.can(perm::CREATE_PUBLIC_THREADS)) && button(ui, t, "threads.new", "New thread", true) {
            self.form = Some(Form::NewThread { guild: guild.clone(), channel: channel.clone() });
            self.set_field("form.thread.name", "");
            self.new_thread_members.clear();
            return;
        }
        if self.option_row(ui, t, "threads.archived", ("Show threads that are put away", None), self.show_archived_threads, OptionKind::Checkbox) {
            self.show_archived_threads = !self.show_archived_threads;
        }
        let shown: Vec<_> = ch.threads.iter().filter(|th| self.show_archived_threads || !th.archived).cloned().collect();
        if shown.is_empty() {
            ui.text("No threads yet. Start one from a message's menu.", &text(t, 13, true));
        }
        for th in shown {
            let _row = ui.element(&ElementDesc::new().id(format!("threads.row.{}", th.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _name = ui.element(&ElementDesc::new().id(format!("threads.name.{}", th.id)).width(Sizing::Grow).height(Sizing::Fit));
                ui.text(&format!("{}{}  ({} {}){}", th.name, if th.private { "  (private)" } else { "" }, th.replies, if th.replies == 1 { "reply" } else { "replies" }, if th.archived { "  put away" } else { "" }), &text(t, 14, false));
            }
            if button(ui, t, &format!("threads.open.{}", th.id), "Open", false) {
                self.open_thread(&guild, &channel, &th.id);
                break;
            }
        }
    }

    /// The form for a private thread: its name and who is in it.
    pub(super) fn new_thread_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(Form::NewThread { guild, .. }) = &self.form else { return };
        let Some(g) = self.snapshot.guild(guild).cloned() else { return };
        self.field(ui, t, "form.thread.name", "Thread name", false);
        let may_private = g.can(perm::CREATE_PRIVATE_THREADS);
        if may_private && self.option_row(ui, t, "newthread.private", ("Private thread", Some("Only the people you pick can read it: what is said in it is sealed to them, so nobody else in the channel, and not the server, can read it")), self.new_thread_private, OptionKind::Checkbox) {
            self.new_thread_private = !self.new_thread_private;
        }
        if self.new_thread_private && may_private {
            ui.text("Who is in it", &text(t, 12, true));
            let mut chosen = std::mem::take(&mut self.new_thread_members);
            self.member_choices(ui, t, &g, "newthread.member", &[], &mut chosen);
            self.new_thread_members = chosen;
        }
    }

    /// Makes the private thread the form describes.
    pub(super) fn create_private_thread(&mut self, guild: String, channel: String) -> bool {
        let name = self.value("form.thread.name");
        if name.trim().is_empty() {
            self.error = Some("Give the thread a name.".into());
            return false;
        }
        let private = self.new_thread_private;
        let members: Vec<String> = if private { self.new_thread_members.iter().cloned().collect() } else { Vec::new() };
        self.cmd(Command::CreateThread { guild, channel, name, private, members, root: None });
        self.new_thread_members.clear();
        self.clear("form.thread.name");
        true
    }

    /// The form for asking a channel a question.
    pub(super) fn poll_form_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        self.field(ui, t, "form.poll.question", "Question", false);
        ui.text("Options (at least two)", &text(t, 12, true));
        for k in 0..POLL_FIELDS {
            self.field(ui, t, &format!("form.poll.option.{k}"), &format!("Option {}", k + 1), false);
        }
        if self.option_row(ui, t, "form.poll.multi", ("Allow more than one answer", None), self.poll_multi, OptionKind::Checkbox) {
            self.poll_multi = !self.poll_multi;
        }
        let (label, _) = POLL_LENGTHS.get(self.poll_length % POLL_LENGTHS.len()).copied().unwrap_or(("Never closes", 0));
        if button(ui, t, "form.poll.length", &format!("Voting: {label}"), false) {
            self.poll_length = (self.poll_length + 1) % POLL_LENGTHS.len();
        }
    }

    /// Sends the poll the form describes, if it is complete.
    pub(super) fn send_poll_form(&mut self, guild: String, channel: String) -> bool {
        let question = self.value("form.poll.question");
        let options: Vec<String> = (0..POLL_FIELDS).map(|k| self.value(&format!("form.poll.option.{k}")).trim().to_owned()).filter(|o| !o.is_empty()).collect();
        if question.trim().is_empty() || options.len() < 2 {
            self.error = Some("Ask a question and give at least two options.".into());
            return false;
        }
        let ends_secs = POLL_LENGTHS.get(self.poll_length % POLL_LENGTHS.len()).map_or(0, |l| l.1);
        self.cmd(Command::SendPoll { guild, channel, question, options, multi: self.poll_multi, ends_secs });
        for k in 0..POLL_FIELDS {
            self.clear(&format!("form.poll.option.{k}"));
        }
        self.clear("form.poll.question");
        true
    }

    /// Under the newest message of a long run of replies (each answering the one before, three deep or more): a nudge to move it to a thread,
    /// as Discord does. "Create Thread" starts one under the run's first message and opens it; "Dismiss" hides the nudge for that run.
    pub(super) fn thread_prompt(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, messages: &[MessageSnap], gid: &str, cid: &str) {
        let Some(m) = messages.get(i) else { return };
        let Some((root, depth)) = reply_run(messages, i) else { return };
        // Only the newest message of the run, and only for someone who may start a thread there.
        if depth < REPLY_RUN || messages.iter().any(|x| x.reply_to == m.id) || self.thread_prompt_dismissed.contains(&root.id) || !self.snapshot.guild(gid).is_some_and(|g| g.can(perm::CREATE_PUBLIC_THREADS)) {
            return;
        }
        let _bar = ui.element(&ElementDesc::new().id(format!("threadprompt.{i}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(10, 6)).child_gap(8).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        {
            let _words = ui.element(&ElementDesc::new().id(format!("threadprompt.{i}.words")).width(Sizing::Grow).height(Sizing::Fit));
            ui.text("Want to keep this conversation organised? Move it to a thread.", &text(t, 13, true));
        }
        if button(ui, t, &format!("threadprompt.{i}.create"), "Create Thread", true) {
            let name: String = root.text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(40).collect();
            let name = if name.is_empty() { "Thread".to_owned() } else { name };
            self.cmd(Command::CreateThread { guild: gid.to_owned(), channel: cid.to_owned(), name, private: false, members: Vec::new(), root: Some(root.id.clone()) });
            self.thread_prompt_dismissed.insert(root.id.clone());
            self.open_thread(gid, cid, &root.id);
        }
        if button(ui, t, &format!("threadprompt.{i}.dismiss"), "Dismiss", false) {
            self.thread_prompt_dismissed.insert(root.id.clone());
        }
    }
}

/// How many replies in a row it takes to offer a thread.
const REPLY_RUN: usize = 3;

/// The message a chain of replies started from, and how many replies deep message `i` is (each answers the one before; a message that is not
/// a reply is 0 deep). `None` for a message that is not a reply, or whose chain leaves the list.
fn reply_run(messages: &[MessageSnap], i: usize) -> Option<(&MessageSnap, usize)> {
    let mut at = messages.get(i)?;
    let mut depth = 0;
    while !at.reply_to.is_empty() && depth < 50 {
        let Some(parent) = messages.iter().find(|x| x.id == at.reply_to) else { break };
        at = parent;
        depth += 1;
    }
    (depth > 0).then_some((at, depth))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: &str, reply_to: &str) -> MessageSnap {
        MessageSnap { id: id.into(), reply_to: reply_to.into(), ..Default::default() }
    }

    #[test]
    fn a_run_of_replies_is_counted_from_the_message_it_started_with() {
        let all = vec![msg("a", ""), msg("b", "a"), msg("c", "b"), msg("d", "c"), msg("x", ""), msg("e", "gone")];
        assert!(reply_run(&all, 0).is_none(), "a message that is not a reply");
        assert_eq!(reply_run(&all, 1).map(|(r, d)| (r.id.as_str(), d)), Some(("a", 1)));
        assert_eq!(reply_run(&all, 3).map(|(r, d)| (r.id.as_str(), d)), Some(("a", 3)), "three replies deep");
        assert!(reply_run(&all, 5).is_none(), "an answer to a message that is not in view");
    }
}
