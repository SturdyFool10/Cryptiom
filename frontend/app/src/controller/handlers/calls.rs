//! Voice calls and their settings.

use super::*;

/// Does the command if it is one of these; hands it back if it is not.
pub(in crate::controller) fn handle(c: &mut Client, env: &mut Env<'_>, cmd: Command) -> Result<Flow, frontend_client::ClientError> {
    let send = env.send;
    match cmd {
        Command::JoinCall { guild, channel } => {
            let (g, ch) = ids(&guild, &channel)?;
            send(Event::Busy("Connecting to voice...".into()));
            c.join_call(&g, &ch)?;
            send(Event::Call(call_snap(c)));
        }
        Command::LeaveCall => {
            // The window is told the call is over whether or not leaving went smoothly: it is over on this computer either way.
            let left = c.leave_call();
            send(Event::Call(None));
            left?;
        }
        Command::SetAudio { audio } => c.set_audio(audio),
        Command::SetVideo { video } => c.set_video(video),
        Command::SetCamera { on } => {
            if on {
                c.start_camera()?;
            } else {
                c.stop_camera()?;
            }
            send(Event::Call(call_snap(c)));
        }
        Command::TestCamera { on } => {
            c.test_camera(on);
            send(Event::CameraTest { on });
            return Ok(Flow::Quiet);
        }
        Command::ProbeVideo => {
            send(Event::Busy("Looking for cameras...".into()));
            send(Event::VideoAbilities(Client::probe_video()));
        }
        Command::SetVoiceBitrate { guild, channel, kbps, lossless } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.set_voice_bitrate(&g, &ch, kbps, lossless)?;
        }
        Command::SetCallState { muted, deafened, live, priority } => {
            c.set_call_state(muted, deafened, live, priority)?;
            send(Event::Call(call_snap(c)));
        }
        other => return Ok(Flow::Unhandled(other)),
    }
    Ok(Flow::Snapshot)
}
