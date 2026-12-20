//! The channel list: how it is shown, and what a drag and drop turns into.
//!
//! A guild's list has two levels. At the top sit categories and channels that belong to no category, in one sequence; inside a
//! category sit its channels (categories do not nest). Each entry has a `position` among its siblings. A drop is turned into
//! the smallest set of `(channel, category, position)` entries that gives the new order, which the guild's server checks
//! against the signed log as one event (`ChannelsMove`).

use crate::app::{LayoutKind, LayoutSnap};

/// Where something was dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DropAt {
    /// On a category: a channel becomes its topmost child.
    Into(String),
    /// Just above this entry.
    Before(String),
    /// Just below this entry.
    After(String),
    /// At the very end of the top level.
    End,
}

/// The entries in the order they are shown: each top-level entry, and after a category its children.
pub fn ordered(layout: &[LayoutSnap]) -> Vec<&LayoutSnap> {
    let mut top: Vec<&LayoutSnap> = layout.iter().filter(|l| l.parent.is_none()).collect();
    top.sort_by(|a, b| (a.position, &a.name, &a.id).cmp(&(b.position, &b.name, &b.id)));
    let mut out = Vec::with_capacity(layout.len());
    for item in top {
        out.push(item);
        if item.kind == LayoutKind::Category {
            let mut kids: Vec<&LayoutSnap> = layout.iter().filter(|l| l.parent.as_deref() == Some(item.id.as_str())).collect();
            kids.sort_by(|a, b| (a.position, &a.name, &a.id).cmp(&(b.position, &b.name, &b.id)));
            out.extend(kids);
        }
    }
    out
}

/// The ids in one list (`None` is the top level), in order.
fn list(layout: &[LayoutSnap], parent: Option<&str>) -> Vec<String> {
    let mut items: Vec<&LayoutSnap> = layout.iter().filter(|l| l.parent.as_deref() == parent).collect();
    items.sort_by(|a, b| (a.position, &a.name, &a.id).cmp(&(b.position, &b.name, &b.id)));
    items.into_iter().map(|l| l.id.clone()).collect()
}

/// What dropping `dragged` at `at` changes: every entry whose category or place differs afterwards, as
/// `(id, category, place)`. `None` when the drop means nothing (onto itself, a category into a category, an unknown entry) or
/// changes nothing.
pub fn plan_move(layout: &[LayoutSnap], dragged: &str, at: &DropAt) -> Option<Vec<(String, Option<String>, u32)>> {
    let item = layout.iter().find(|l| l.id == dragged)?;
    let is_category = item.kind == LayoutKind::Category;
    let find = |id: &str| layout.iter().find(|l| l.id == id);

    // Where it lands: which list, and at what index in it (before the dragged entry is taken out of its old place).
    let (dest_parent, mut index): (Option<String>, usize) = match at {
        DropAt::Into(category) => {
            let cat = find(category)?;
            if cat.kind != LayoutKind::Category || is_category {
                return None;
            }
            (Some(category.clone()), 0)
        }
        DropAt::Before(id) | DropAt::After(id) => {
            let target = find(id)?;
            if target.id == dragged {
                return None;
            }
            let after = matches!(at, DropAt::After(_));
            // A category cannot go inside another, so a drop beside a channel that is in a category means beside that category.
            let (parent, anchor) = match (&target.parent, is_category) {
                (Some(p), true) => (None, p.clone()),
                (parent, _) => (parent.clone(), target.id.clone()),
            };
            if anchor == dragged {
                return None;
            }
            let siblings = list(layout, parent.as_deref());
            let at_index = siblings.iter().position(|s| *s == anchor)?;
            (parent, at_index + usize::from(after))
        }
        DropAt::End => (None, list(layout, None).len()),
    };

    let old_parent = item.parent.clone();
    let mut source = list(layout, old_parent.as_deref());
    let old_index = source.iter().position(|s| s == dragged)?;
    let mut dest = if dest_parent == old_parent { source.clone() } else { list(layout, dest_parent.as_deref()) };
    // Taking it out of its list shifts what came after it.
    if dest_parent == old_parent {
        dest.remove(old_index);
        if index > old_index {
            index -= 1;
        }
    } else {
        source.remove(old_index);
    }
    dest.insert(index.min(dest.len()), dragged.to_owned());

    let mut moves = Vec::new();
    let mut place = |ids: &[String], parent: &Option<String>| {
        for (n, id) in ids.iter().enumerate() {
            let Some(was) = find(id) else { continue };
            let n = u32::try_from(n).unwrap_or(u32::MAX);
            if was.parent != *parent || was.position != n || id == dragged {
                moves.push((id.clone(), parent.clone(), n));
            }
        }
    };
    place(&dest, &dest_parent);
    if dest_parent != old_parent {
        place(&source, &old_parent);
    }
    // Nothing really moved: the dragged entry is already exactly there.
    if let [(_, _, place)] = moves.as_slice()
        && item.parent == dest_parent
        && item.position == *place
    {
        return None;
    }
    (!moves.is_empty()).then_some(moves)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, kind: LayoutKind, parent: Option<&str>, position: u32) -> LayoutSnap {
        LayoutSnap { id: id.into(), name: id.into(), kind, parent: parent.map(str::to_owned), position, can_manage: true, bitrate_kbps: 0, lossless: false, expire_secs: 0, overwrites: Vec::new() }
    }

    /// "general use" (welcome, chat, lounge voice) above "important" (rules, news), and a loose channel at the top.
    fn sample() -> Vec<LayoutSnap> {
        use LayoutKind::*;
        vec![
            item("loose", Text, None, 0),
            item("general", Category, None, 1),
            item("welcome", Text, Some("general"), 0),
            item("chat", Text, Some("general"), 1),
            item("lounge", Voice, Some("general"), 2),
            item("important", Category, None, 2),
            item("rules", Text, Some("important"), 0),
            item("news", Text, Some("important"), 1),
        ]
    }

    /// Applies a plan and returns the shown order, so a test can read the result.
    fn apply(mut layout: Vec<LayoutSnap>, plan: &[(String, Option<String>, u32)]) -> Vec<String> {
        for (id, parent, position) in plan {
            if let Some(l) = layout.iter_mut().find(|l| l.id == *id) {
                l.parent = parent.clone();
                l.position = *position;
            }
        }
        ordered(&layout).iter().map(|l| l.id.clone()).collect()
    }

    fn order(layout: &[LayoutSnap]) -> Vec<String> {
        ordered(layout).iter().map(|l| l.id.clone()).collect()
    }

    #[test]
    fn the_list_is_shown_top_level_first_with_each_categorys_children_under_it() {
        assert_eq!(order(&sample()), ["loose", "general", "welcome", "chat", "lounge", "important", "rules", "news"]);
    }

    #[test]
    fn dropping_a_channel_on_a_category_makes_it_the_topmost_child() {
        let plan = plan_move(&sample(), "news", &DropAt::Into("general".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["loose", "general", "news", "welcome", "chat", "lounge", "important", "rules"]);
        // A loose channel can be filed the same way, and a category cannot be filed into another.
        let plan = plan_move(&sample(), "loose", &DropAt::Into("important".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["general", "welcome", "chat", "lounge", "important", "loose", "rules", "news"]);
        assert!(plan_move(&sample(), "general", &DropAt::Into("important".into())).is_none());
    }

    #[test]
    fn dragging_the_lower_category_above_the_upper_one_reorders_them_and_the_children_come_along() {
        let plan = plan_move(&sample(), "important", &DropAt::Before("general".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["loose", "important", "rules", "news", "general", "welcome", "chat", "lounge"]);
        // Only the categories' places change; nothing about the children is sent.
        assert!(plan.iter().all(|(id, parent, _)| parent.is_none() && (id == "important" || id == "general")), "{plan:?}");
        let plan = plan_move(&sample(), "general", &DropAt::After("important".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["loose", "important", "rules", "news", "general", "welcome", "chat", "lounge"]);
    }

    #[test]
    fn dropping_beside_a_channel_reorders_within_its_category_or_moves_across() {
        let plan = plan_move(&sample(), "lounge", &DropAt::Before("welcome".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["loose", "general", "lounge", "welcome", "chat", "important", "rules", "news"]);
        let plan = plan_move(&sample(), "welcome", &DropAt::After("chat".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["loose", "general", "chat", "welcome", "lounge", "important", "rules", "news"]);
        // Across categories: it leaves one list (which closes up) and joins the other.
        let plan = plan_move(&sample(), "chat", &DropAt::Before("news".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["loose", "general", "welcome", "lounge", "important", "rules", "chat", "news"]);
        // Out of a category to the top level, beside a loose channel.
        let plan = plan_move(&sample(), "chat", &DropAt::After("loose".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["loose", "chat", "general", "welcome", "lounge", "important", "rules", "news"]);
    }

    #[test]
    fn a_category_dropped_beside_a_channel_of_another_category_goes_beside_that_category() {
        let plan = plan_move(&sample(), "general", &DropAt::After("rules".into())).unwrap();
        assert_eq!(apply(sample(), &plan), ["loose", "important", "rules", "news", "general", "welcome", "chat", "lounge"]);
        let plan = plan_move(&sample(), "important", &DropAt::End).unwrap_or_default();
        assert!(plan.is_empty(), "already last: nothing to do");
        let plan = plan_move(&sample(), "loose", &DropAt::End).unwrap();
        assert_eq!(apply(sample(), &plan), ["general", "welcome", "chat", "lounge", "important", "rules", "news", "loose"]);
    }

    #[test]
    fn drops_that_mean_nothing_are_ignored() {
        assert!(plan_move(&sample(), "chat", &DropAt::Before("chat".into())).is_none());
        assert!(plan_move(&sample(), "chat", &DropAt::After("welcome".into())).is_none(), "already right after welcome");
        assert!(plan_move(&sample(), "general", &DropAt::Before("welcome".into())).is_none(), "its own child");
        assert!(plan_move(&sample(), "ghost", &DropAt::End).is_none());
        assert!(plan_move(&sample(), "chat", &DropAt::Into("loose".into())).is_none(), "a channel is not a category");
    }
}
