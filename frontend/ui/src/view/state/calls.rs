//! The call this device is in, as the window knows it, and what the person chose for the next one.

use super::super::*;

/// The call this device is in, as the window knows it, and what the person chose for the next one.
pub(in crate::view) struct CallUiState {
    /// The call this device is in.
    pub(in crate::view) call: Option<CallSnap>,
    /// Your own mute, deafen and game-activity choices (applied to calls you join).
    pub(in crate::view) pref_muted: bool,
    pub(in crate::view) pref_deafened: bool,
    /// Whether this person has said they are broadcasting in the call they are in (the red LIVE mark); cleared when the call ends.
    /// Priority speaking is asked for, not given: it stays off until the person switches it on, and ends with the call.
    pub(in crate::view) pref_priority: bool,
    pub(in crate::view) pref_live: bool,
    pub(in crate::view) pref_game_activity: bool,
    pub(in crate::view) was_in_call: bool,
    /// Which way the crowns in the member list face.
    /// The last call and camera problems that were posted as notifications, so each is said once, not every frame.
    pub(in crate::view) last_error: Option<String>,
    /// The voice screen is open on this (guild, channel).
    pub(in crate::view) voice_screen: Option<(String, String)>,
}

impl CallUiState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            call: None,
            pref_muted: false,
            pref_deafened: false,
            pref_priority: false,
            pref_live: false,
            pref_game_activity: true,
            was_in_call: false,
            last_error: None,
            voice_screen: None,
        }
    }
}
