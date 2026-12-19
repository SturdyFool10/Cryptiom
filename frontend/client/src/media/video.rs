//! Video in a call: an encoded picture cut into pieces that each go as one encrypted datagram, and put back together on the other side.
//!
//! A piece is sealed like a piece of sound is: by SFrame under the sender's call key, inside the relay's hop. So the relay carries video it cannot read, and so does anyone
//! who watches the network. What a piece says about itself is inside that: which format, whether the picture is a key frame, which picture it belongs to and its place among
//! the pieces. A picture with a piece missing is dropped (UDP does not resend), and the next key frame puts the picture right.

use std::collections::HashMap;

use cryptiom_client_model::video::VideoFormat;
use cryptiom_constants::frontend::client::media::{TAG_VIDEO, VIDEO_CHUNK, VIDEO_MAX_PIECES};
use zeroize::Zeroizing;

use super::{MediaPipe, media};
use crate::Result;

/// A whole encoded picture from one participant. The bytes are wiped when it is dropped.
pub struct VideoPacket {
    pub slot: u32,
    pub format: VideoFormat,
    pub key: bool,
    /// Counts up by one for each picture the sender makes (and wraps), so a gap shows that something was lost.
    pub number: u32,
    pub data: Zeroizing<Vec<u8>>,
}

/// The header of a piece: format, flags (the lowest bit says key frame), the picture's number, how many pieces it has, which this is.
const HEADER: usize = 10;

/// A picture being put together.
struct Partial {
    number: u32,
    format: VideoFormat,
    key: bool,
    pieces: Vec<Option<Zeroizing<Vec<u8>>>>,
    have: u16,
}

/// Puts pieces back together, for every sender at once. Only the newest picture of a sender is held: a piece of an older one is dropped, and a newer one's first piece
/// drops an unfinished older one.
#[derive(Default)]
pub(super) struct Assembler {
    partial: HashMap<u32, Partial>,
    done: HashMap<u32, u32>,
}

/// Whether picture `a` is newer than `b`, counting round the end.
fn newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 1 << 31
}

impl Assembler {
    /// Takes the body of a video piece (what follows its tag). Gives the picture if this piece finished it.
    pub(super) fn push(&mut self, slot: u32, body: &[u8]) -> Option<VideoPacket> {
        let (head, chunk) = body.split_at_checked(HEADER)?;
        let [format, flags, n0, n1, n2, n3, c0, c1, i0, i1] = <[u8; HEADER]>::try_from(head).ok()?;
        let format = VideoFormat::from_id(format)?;
        let (number, count, index) = (u32::from_be_bytes([n0, n1, n2, n3]), u16::from_be_bytes([c0, c1]), u16::from_be_bytes([i0, i1]));
        if count == 0 || count > VIDEO_MAX_PIECES || index >= count || chunk.len() > VIDEO_CHUNK {
            return None;
        }
        if self.done.get(&slot).is_some_and(|d| !newer(number, *d)) {
            return None;
        }
        let current = self.partial.get(&slot).map(|p| p.number);
        match current {
            Some(c) if newer(c, number) => return None,
            Some(c) if c != number => {
                self.partial.remove(&slot);
            }
            _ => {}
        }
        let partial = self.partial.entry(slot).or_insert_with(|| Partial { number, format, key: flags & 1 == 1, pieces: vec![None; usize::from(count)], have: 0 });
        if partial.pieces.len() != usize::from(count) || partial.format != format {
            self.partial.remove(&slot);
            return None;
        }
        let place = partial.pieces.get_mut(usize::from(index))?;
        if place.is_none() {
            *place = Some(Zeroizing::new(chunk.to_vec()));
            partial.have += 1;
        }
        if partial.have < count {
            return None;
        }
        let finished = self.partial.remove(&slot)?;
        let mut data = Zeroizing::new(Vec::with_capacity(finished.pieces.len() * VIDEO_CHUNK));
        for piece in finished.pieces.iter().flatten() {
            data.extend_from_slice(piece);
        }
        self.done.insert(slot, number);
        Some(VideoPacket { slot, format: finished.format, key: finished.key, number, data })
    }

    /// Forgets everything held for a sender (they left the call).
    pub(super) fn forget(&mut self, slot: u32) {
        self.partial.remove(&slot);
        self.done.remove(&slot);
    }
}

impl MediaPipe {
    /// Sends one encoded picture: cut into pieces, each sealed and sent. Not all of them arriving is the network's doing; the receiver drops the picture.
    pub fn send_video(&mut self, format: VideoFormat, key: bool, data: &[u8]) -> Result<()> {
        let pieces: Vec<&[u8]> = data.chunks(VIDEO_CHUNK).collect();
        let count = u16::try_from(pieces.len()).ok().filter(|c| *c <= VIDEO_MAX_PIECES).ok_or_else(|| media("a video picture was too large to send"))?;
        let number = self.video_sent;
        self.video_sent = self.video_sent.wrapping_add(1);
        for (index, piece) in pieces.iter().enumerate() {
            let mut body = Zeroizing::new(Vec::with_capacity(HEADER + piece.len()));
            body.extend_from_slice(&[format.id(), u8::from(key)]);
            body.extend_from_slice(&number.to_be_bytes());
            body.extend_from_slice(&count.to_be_bytes());
            body.extend_from_slice(&u16::try_from(index).map_err(|_| media("a video picture had too many pieces"))?.to_be_bytes());
            body.extend_from_slice(piece);
            self.send_payload(TAG_VIDEO, &body)?;
        }
        Ok(())
    }

    /// The pictures that arrived whole since the last call.
    pub fn take_video(&mut self) -> Vec<VideoPacket> {
        std::mem::take(&mut self.video_ready)
    }

    /// Drops what is held for a participant who left.
    pub fn forget_video(&mut self, slot: u32) {
        self.video_in.forget(slot);
    }
}

#[cfg(test)]
mod tests;
