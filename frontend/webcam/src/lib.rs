//! Webcams: taking the picture, making it into video, and showing what other people send.
//!
//! A picture from a camera exists only in memory, only as long as it is being used: every buffer that holds one (the camera's frame, the converted frame, the encoded
//! packets and the decoded picture) is wiped as it is released, and nothing here ever writes one to disk.
//!
//! * [`frame`] and [`convert`]: the frame types, and changing between the shapes cameras and codecs use.
//! * [`capture`]: finding and reading a camera.
//! * [`encode`]: the encoders, hardware and software, and choosing among them from the person's settings.
//! * [`decode`]: one decoder for every format.

pub mod capture;
pub mod convert;
pub mod decode;
pub mod encode;
pub mod frame;

pub use frame::{Picture, YuvFrame};

#[cfg(test)]
mod tests;
