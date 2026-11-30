//! Looking at pictures on this computer, off the thread that talks to the servers: one worker takes pictures one at a time, loads the
//! detection model the first time it is needed (fetching it if this computer does not have it yet), and says what it made of each.

use cryptiom_ui::exec::{self, EventSender as Sender, Receiver, Sender as JobSender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cryptiom_client_model::app::Event;
use cryptiom_client_model::censor::{Level, Verdict};
use cryptiom_detect::model::Model;
use cryptiom_detect::{DetectError, Detector, Safety};
use std::path::Path;

/// After the model could not be had, the next picture waits this long before it tries again, so a computer with no network is not asked
/// to try for every picture.
const RETRY_AFTER: Duration = Duration::from_secs(60);

struct Job {
    file_id: String,
    bytes: Vec<u8>,
}

/// A handle to the worker.
#[derive(Clone)]
pub struct Scanner {
    jobs: JobSender<Job>,
    wanted: Arc<Mutex<(Level, bool)>>,
}

impl Scanner {
    /// Starts the worker. Its verdicts go out as `Event::FileScan`.
    pub fn start(events: Sender<Event>) -> Self {
        let (jobs, inbox) = channel::<Job>();
        let wanted = Arc::new(Mutex::new((Level::default(), true)));
        let seen_by_worker = wanted.clone();
        exec::spawn(work(inbox, events, seen_by_worker));
        Self { jobs, wanted }
    }

    /// What is to be hidden on this computer: images by `level`, and gore if `gore`.
    pub fn set(&self, level: Level, gore: bool) {
        if let Ok(mut w) = self.wanted.lock() {
            *w = (level, gore);
        }
    }

    /// Has a picture looked at.
    pub fn submit(&self, file_id: String, bytes: Vec<u8>) {
        let _ = self.jobs.send(Job { file_id, bytes });
    }
}

async fn work(mut inbox: Receiver<Job>, events: Sender<Event>, wanted: Arc<Mutex<(Level, bool)>>) {
    let mut bodies = Loaded::<Detector>::new("the body-part detector", &cryptiom_detect::model::NUDENET, Detector::load);
    // For finding out whether a bigger model would see what this one misses: the large model is only used if its file is already in the model
    // folder (nothing is downloaded for it), and only to write what it sees to the log. It decides nothing.
    let mut large: Option<Option<Detector>> = None;
    let mut gore = Loaded::<Safety>::new("the gore detector", &cryptiom_detect::model::SAFETY, Safety::load);
    // A picture is looked at one at a time; between pictures the task waits on its channel and holds no worker.
    while let Some(job) = inbox.recv().await {
        let (level, hide_gore) = wanted.lock().map_or((Level::default(), true), |w| *w);
        // Only what the settings ask for is looked for (and only then is a model fetched).
        let mut verdict = Verdict::default();
        if level.runs_detector() {
            // Every frame of an animated image is looked at, from the file itself (see `cryptiom_detect::frames`); the image is not shown until all are.
            match bodies.get().and_then(|d| look_at_bodies(d, &job.bytes)) {
                Ok((found, scores, counted)) => {
                    // The best score of each class that decides it, so a miss can be told from a near miss (male genitals hide at 0.25, the rest at 0.45).
                    let best: Vec<String> = scores.iter().map(|(label, score)| format!("{label}={score:.2}")).collect();
                    tracing::info!(file = %job.file_id, frames = counted.frames, looked_at = counted.distinct, scores = %best.join(" "), "what the model saw");
                    verdict.features = Some(found);
                }
                Err(why) => verdict.failed = Some(why),
            }
        }
        if level.runs_detector() {
            let detector = large.get_or_insert_with(|| {
                let path = cryptiom_detect::model::default_dir()?.join("nudenet-640m-v3.4.onnx");
                path.is_file().then(|| Detector::load_sized(&path, cryptiom_detect::infer::LARGE_SIDE).map_err(|e| tracing::warn!(error = %e, "the large model could not be loaded")).ok()).flatten()
            });
            if let Some(Ok((features, scores))) = detector.as_ref().map(|d| d.inspect(&job.bytes)) {
                let best: Vec<String> = scores.iter().map(|(label, score)| format!("{label}={score:.2}")).collect();
                tracing::info!(file = %job.file_id, features = ?features, scores = %best.join(" "), "what the LARGE model saw (for comparison only)");
            }
        }
        // The general classifier gives both the gore answer and a second opinion on whether the picture is sexually explicit (for what the
        // body-part detector does not recognise, drawings mostly): one look, used for either.
        if hide_gore || level.runs_detector() {
            match gore.get().and_then(|g| look_in_general(g, &job.bytes)) {
                Ok(odds) => {
                    tracing::info!(file = %job.file_id, explicit = format!("{:.2}", odds.explicit), gore = odds.gore, "what the general classifier saw (the worst frame)");
                    if hide_gore {
                        verdict.gore = Some(odds.gore);
                    }
                    if level.runs_detector() {
                        verdict.explicit = Some((odds.explicit * 100.0).round().clamp(0.0, 100.0) as u8);
                    }
                }
                Err(why) => verdict.failed = verdict.failed.take().or(Some(why)),
            }
        }
        tracing::info!(file = %job.file_id, level = ?level, features = ?verdict.features, gore = ?verdict.gore, explicit = ?verdict.explicit, failed = ?verdict.failed, "picture checked");
        if events.send(Event::FileScan { file_id: job.file_id, verdict }).is_err() {
            return;
        }
    }
}

/// What the body-part detector found over every frame of the image: everything a person may hide, the best score of each deciding class, and how many frames
/// there were and how many were different pictures.
fn look_at_bodies(detector: &Detector, bytes: &[u8]) -> Result<(Vec<cryptiom_detect::Feature>, Vec<(&'static str, f32)>, cryptiom_detect::frames::Count), String> {
    let mut features: Vec<cryptiom_detect::Feature> = Vec::new();
    let mut scores: Vec<(&'static str, f32)> = Vec::new();
    let counted = cryptiom_detect::frames::for_each(bytes, |frame| {
        let (found, best) = detector.inspect_rgb(frame)?;
        for feature in found {
            if !features.contains(&feature) {
                features.push(feature);
            }
        }
        for (label, score) in best {
            match scores.iter_mut().find(|(l, _)| *l == label) {
                Some(slot) => slot.1 = slot.1.max(score),
                None => scores.push((label, score)),
            }
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    Ok((features, scores, counted))
}

/// What the general classifier made of the worst frame.
struct Worst {
    explicit: f32,
    gore: bool,
}

fn look_in_general(classifier: &Safety, bytes: &[u8]) -> Result<Worst, String> {
    let mut worst = Worst { explicit: 0.0, gore: false };
    cryptiom_detect::frames::for_each(bytes, |frame| {
        let odds = classifier.odds_rgb(frame)?;
        worst.explicit = worst.explicit.max(odds.nsfw);
        worst.gore |= odds.is_gore();
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    Ok(worst)
}

/// A model that is loaded the first time it is needed. If that fails, it is not tried again for a while.
struct Loaded<T> {
    name: &'static str,
    model: &'static Model,
    load: fn(&Path) -> Result<T, DetectError>,
    value: Option<T>,
    failed: Option<(Instant, String)>,
}

impl<T> Loaded<T> {
    fn new(name: &'static str, model: &'static Model, load: fn(&Path) -> Result<T, DetectError>) -> Self {
        Self { name, model, load, value: None, failed: None }
    }

    /// The model, fetched and loaded if it is not yet; an error in words if it cannot be had.
    fn get(&mut self) -> Result<&T, String> {
        if self.value.is_none() {
            if let Some((at, why)) = &self.failed
                && at.elapsed() < RETRY_AFTER
            {
                return Err(why.clone());
            }
            let loaded = cryptiom_detect::model::default_dir()
                .ok_or_else(|| "there is no cache folder to keep the model in".to_owned())
                .and_then(|dir| cryptiom_detect::model::ensure(self.model, &dir).map_err(|e| e.to_string()))
                .and_then(|path| (self.load)(&path).map_err(|e| e.to_string()));
            match loaded {
                Ok(v) => {
                    self.value = Some(v);
                    self.failed = None;
                }
                Err(why) => {
                    let why = format!("{} is not available: {why}", self.name);
                    tracing::warn!(error = %why, "image detection");
                    self.failed = Some((Instant::now(), why.clone()));
                    return Err(why);
                }
            }
        }
        self.value.as_ref().ok_or_else(|| format!("{} is not available", self.name))
    }
}
