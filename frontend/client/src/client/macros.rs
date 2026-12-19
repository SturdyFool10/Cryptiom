//! The macros that look a guild or channel up by position (positions shift when a guild is removed, so a position is never assumed to be valid).

/// A guild by position in `$owner.guilds`, or an error saying it is gone (positions shift when a guild is removed, for
/// example after you are kicked, so a position is never assumed to still be valid). These borrow only the `guilds`
/// field, so the rest of the client stays usable alongside them. They need an enclosing function that returns
/// `Result`.
macro_rules! live {
    ($owner:expr, $gi:expr) => {
        $owner.guilds.get($gi).ok_or_else(|| {
            local("that server is no longer in your list (you may have just been removed from it)")
        })?
    };
}

macro_rules! live_mut {
    ($owner:expr, $gi:expr) => {
        $owner.guilds.get_mut($gi).ok_or_else(|| {
            local("that server is no longer in your list (you may have just been removed from it)")
        })?
    };
}

macro_rules! live_channel {
    ($owner:expr, $gi:expr, $ci:expr) => {
        live!($owner, $gi)
            .channels
            .get($ci)
            .ok_or_else(|| local("that channel is no longer in the server"))?
    };
}

macro_rules! live_channel_mut {
    ($owner:expr, $gi:expr, $ci:expr) => {
        live_mut!($owner, $gi)
            .channels
            .get_mut($ci)
            .ok_or_else(|| local("that channel is no longer in the server"))?
    };
}
