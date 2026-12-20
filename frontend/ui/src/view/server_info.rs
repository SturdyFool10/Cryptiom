//! The information group of a server's navigation panel, under the moderation group: a few counts of what is in the server, for everyone.

use cryptiom_client_model::app::{GuildSnap, LayoutKind};

use super::*;

/// The numbers the group shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ServerCounts {
    pub voice_channels: usize,
    pub text_channels: usize,
    /// People whose status is anything but offline.
    pub online: usize,
    /// People in a voice channel now (each counted once).
    pub in_voice: usize,
}

/// Counts what is in `g`: its voice and text channels (categories are neither), the members who are online, and the people in voice channels.
pub(super) fn server_counts(g: &GuildSnap) -> ServerCounts {
    let count = |kind: LayoutKind| g.layout.iter().filter(|l| l.kind == kind).count();
    let mut talking: Vec<&str> = g.channels.iter().flat_map(|c| c.participants.iter().map(|p| p.account.as_str())).collect();
    talking.sort_unstable();
    talking.dedup();
    ServerCounts { voice_channels: count(LayoutKind::Voice), text_channels: count(LayoutKind::Text), online: g.members.iter().filter(|m| m.status.is_some()).count(), in_voice: talking.len() }
}

impl ClientView {
    /// "INFORMATION" and its four lines (an icon, what it is, a colon, the number), shown in every server.
    pub(super) fn information_group(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        let counts = server_counts(g);
        let _group = ui.element(&ElementDesc::new().id("infogroup".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2));
        ui.text("INFORMATION", &text(t, 12, true));
        for (key, icon, label, number) in [
            ("voice", Icon::Volume, "Voice Channels", counts.voice_channels),
            ("text", Icon::Hash, "Text Channels", counts.text_channels),
            ("online", Icon::Users, "Users Online", counts.online),
            ("invoice", Icon::Microphone, "Users in Voice Chat", counts.in_voice),
        ] {
            let id = format!("infogroup.{key}");
            let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(28.0)).padding(Padding::symmetric(8, 0)).child_gap(6).direction(Direction::LeftToRight).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.icons.draw(ui, &format!("{id}.icon"), icon, t.text_muted, 16.0);
            ui.text(&format!("{label}: {number}"), &text(t, 14, false));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_client_model::app::{ChannelSnap, LayoutSnap, MemberSnap, ParticipantSnap, Status};

    fn layout(id: &str, kind: LayoutKind) -> LayoutSnap {
        LayoutSnap { id: id.into(), kind, ..LayoutSnap::default() }
    }

    fn voice(id: &str, people: &[&str]) -> ChannelSnap {
        ChannelSnap { id: id.into(), participants: people.iter().map(|a| ParticipantSnap { account: (*a).into(), ..ParticipantSnap::default() }).collect(), ..ChannelSnap::default() }
    }

    #[test]
    fn the_counts_are_of_channels_that_are_not_categories_people_not_offline_and_people_in_a_call_once() {
        let g = GuildSnap {
            layout: vec![layout("cat", LayoutKind::Category), layout("t1", LayoutKind::Text), layout("t2", LayoutKind::Text), layout("v1", LayoutKind::Voice), layout("v2", LayoutKind::Voice), layout("v3", LayoutKind::Voice)],
            channels: vec![voice("v1", &["a", "b"]), voice("v2", &["b", "c"]), voice("t1", &[])],
            members: vec![
                MemberSnap { account: "a".into(), status: Some(Status::Online), ..MemberSnap::default() },
                MemberSnap { account: "b".into(), status: Some(Status::Idle), ..MemberSnap::default() },
                MemberSnap { account: "c".into(), status: None, ..MemberSnap::default() },
            ],
            ..GuildSnap::default()
        };
        assert_eq!(server_counts(&g), ServerCounts { voice_channels: 3, text_channels: 2, online: 2, in_voice: 3 });
        assert_eq!(server_counts(&GuildSnap::default()), ServerCounts::default());
    }
}
