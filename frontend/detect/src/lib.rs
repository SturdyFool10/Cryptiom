//! Looking at a picture on this computer to see what is in it, so the app can hide it when the person asked it to.
//!
//! The detector is NudeNet's 320n model (AGPL-3.0, https://github.com/notAI-tech/NudeNet), run with the pure-Rust `tract` engine: nothing
//! native is needed to build or to run it, and the picture never leaves this computer. The model file is not part of the program. It is
//! fetched once, the first time it is needed, into the person's cache directory and checked against a fixed SHA-256 before it is used
//! (see [`model`]).
//!
//! A second, separate model says whether a picture shows gore ([`safety`]).
//!
//! What the model reports is turned into the four things people choose to hide ([`Feature`]) by [`classes`]; the thresholds there are
//! the part that wants tuning on real pictures.

pub mod classes;
pub mod frames;
pub mod infer;
pub mod model;
pub mod safety;

pub use cryptiom_client_model::censor::Feature;
pub use infer::Detector;
pub use safety::Safety;

/// Everything that can go wrong, in words for the person.
#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    #[error("the picture could not be read: {0}")]
    Picture(String),
    #[error("the detection model could not be loaded: {0}")]
    Model(String),
    #[error("the detection model could not be downloaded: {0}")]
    Download(String),
    #[error("the downloaded detection model is not the expected file (it hashes to {0})")]
    WrongModel(String),
    #[error("the detection model failed on this picture: {0}")]
    Run(String),
    #[error("could not use the model folder: {0}")]
    Folder(String),
}
