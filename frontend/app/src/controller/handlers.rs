//! The commands a signed-in account is given, by what they are about. Each part answers the ones that are its own and hands back the rest.

use super::*;

mod account;
mod calls;
mod guilds;
mod members;
mod messages;
mod people;
mod web;
mod window;

/// What the window is told once a command is done.
pub(super) enum Flow {
    /// The command was done: tell the window the new picture.
    Snapshot,
    /// The command was done and the picture did not change (or it sent its own).
    Quiet,
    /// Not one of this part's commands.
    Unhandled(Command),
}

/// What the commands need from the worker beside the client itself.
pub(super) struct Env<'a> {
    pub(super) send: &'a dyn Fn(Event) -> bool,
    pub(super) tx: &'a Sender<Event>,
    pub(super) scanner: &'a crate::scanner::Scanner,
    pub(super) pin_slot: &'a PinSlot,
    pub(super) profile: &'a std::path::Path,
    pub(super) watching: &'a mut Option<(String, String)>,
    pub(super) typers: &'a mut Vec<String>,
    pub(super) kick_typing: &'a mut bool,
}

type Handler = fn(&mut Client, &mut Env<'_>, Command) -> Result<Flow, frontend_client::ClientError>;

/// Gives a command to each part in turn until one takes it.
pub(super) fn dispatch(c: &mut Client, env: &mut Env<'_>, mut cmd: Command) -> Result<Flow, frontend_client::ClientError> {
    let parts: [Handler; 7] = [account::handle, calls::handle, guilds::handle, members::handle, messages::handle, people::handle, window::handle];
    for part in parts {
        match part(c, env, cmd)? {
            Flow::Unhandled(back) => cmd = back,
            done => return Ok(done),
        }
    }
    Err(frontend_client::ClientError::Local("internal error: a sign-in command reached the signed-in handler".into()))
}
