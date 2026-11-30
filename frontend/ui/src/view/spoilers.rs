//! Spoilers as shapes: a rounded, blurred element over hidden text, and a blurred picture with the reason written over it.
//!
//! The words over a picture are white with a black outline (the outline is the same words drawn eight times a pixel and a half away, in
//! black, under the white), so they can be read over any picture.

use cryptiom_client_model::censor::{BlurKind, Reason};
use crate::text_settings::FontSlot;
use sturdy::ui_effects::{ColorAdjust, UiEffect};
use sturdy::assets::RendererTextureHandle;

use super::*;

/// How much a hidden word is blurred: enough that no letter can be read.
const TEXT_BLUR: f32 = 7.0;
/// How a hidden picture is blurred depends on the graphics setting (`BlurQuality`): low is one cheap, very wide blur; medium puts a true
/// Gaussian over that to smooth away the blockiness; high is one Gaussian 45 pixels wide. Whatever the blur, the result is slightly
/// darkened and made a little richer so it looks like frosted glass and not a smear, and the picture is drawn larger than its box so the
/// blur's soft edges fall outside it.
const OVERSCAN: f32 = 1.35;
const WARNING_YELLOW: Vec4 = Vec4::new(0.98, 0.80, 0.18, 1.0);
const OUTLINE: f32 = 1.5;
/// The warning sign behind the words, as wide and as tall as this.
const WARNING_SIZE: f32 = 96.0;
/// The layers of a hidden picture, bottom to top: the blurred picture, the warning sign, the words (and their outline).
const SIGN_Z: i16 = 20;
const WORDS_Z: i16 = 60;

/// A hidden word stands in for no more than this many characters, so a long secret does not make a giant shape.
const MAX_HIDDEN_CHARS: usize = 120;

impl ClientView {
    /// One spoiler in a message: a rounded shape holding the secret, blurred until it is clicked. Once opened it stays open.
    #[allow(clippy::too_many_arguments)] // a message, where it is, and which spoiler of it
    pub(super) fn spoiler_chip(&mut self, ui: &mut Ui<'_>, t: &Theme, m: &MessageSnap, ctx: Option<(&str, &str)>, key: &str, number: usize, secret: &str) {
        let id = format!("{key}.spoiler.{number}");
        let open = self.spoilers_open.contains(&(key.to_owned(), number));
        if open {
            let _shape = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::symmetric(8, 2)).corner_radius(CornerRadius::all(8.0)).background(c(t.raised)));
            self.markdown_piece(ui, t, m, ctx, &format!("{id}.md"), secret, false);
            return;
        }
        let hot = ui.hovered(&id);
        {
            let _shape = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fit).height(Sizing::Fit).padding(Padding::symmetric(10, 4)).corner_radius(CornerRadius::all(8.0)).background(c(if hot { t.hover } else { t.raised })).cursor(HAND).clip(Clip::both()));
            // The secret as plain text (not a Markdown view, which could be selected and copied), blurred.
            let mut blurred = ElementDesc::new().id(format!("{id}.blur")).width(Sizing::Fit).height(Sizing::Fit);
            blurred.effect = UiEffect::blur(TEXT_BLUR).ok();
            let _blur = ui.element(&blurred);
            let flat: String = secret.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(MAX_HIDDEN_CHARS).collect();
            ui.text(&flat, &TextStyle { font_id: FontSlot::Body.font_id(), font_size: self.settings.size, color: c(t.text), wrap: sturdy::ui::TextWrap::None, ..TextStyle::default() });
        }
        if ui.clicked(&id) {
            self.spoilers_open.insert((key.to_owned(), number));
        }
    }

    /// White text with a black outline, `width` wide and wrapped to it, centred.
    pub(super) fn outlined_text(&mut self, ui: &mut Ui<'_>, id: &str, words: &str, size: u16, width: f32) {
        let style = |color: Vec4| TextStyle { font_size: size, color, ..TextStyle::default() };
        let _box = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(width)).height(Sizing::Fit).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
        // The words that give the box its height, drawn in nothing.
        ui.text(words, &style(Vec4::ZERO));
        let copy = |ui: &mut Ui<'_>, n: usize, offset: Vec2, color: Vec4, z: i16| {
            let mut at = Floating::new(FloatTarget::Parent);
            at.element_attach_point = AttachPoint::LeftTop;
            at.parent_attach_point = AttachPoint::LeftTop;
            at.offset = offset;
            at.z_index = z;
            at.capture_pointer = false;
            let _layer = ui.element(&ElementDesc::new().id(format!("{id}.{n}")).width(Sizing::Fixed(width)).height(Sizing::Fit).align(ChildAlignment::new(AlignX::Center, AlignY::Top)).floating(Some(at)));
            ui.text(words, &style(color));
        };
        let k = OUTLINE;
        let around = [(-k, 0.0), (k, 0.0), (0.0, -k), (0.0, k), (-k, -k), (k, -k), (-k, k), (k, k)];
        for (n, (dx, dy)) in around.into_iter().enumerate() {
            copy(ui, n, Vec2::new(dx, dy), Vec4::new(0.0, 0.0, 0.0, 1.0), WORDS_Z);
        }
        copy(ui, 8, Vec2::ZERO, Vec4::ONE, WORDS_Z + 1);
    }

    /// The blurred look of a hidden picture, filling a `w` by `h` box (which clips it), at the chosen quality.
    pub(super) fn blurred_picture(&mut self, ui: &mut Ui<'_>, id: &str, texture: RendererTextureHandle, w: f32, h: f32) {
        let quality = self.blur_quality;
        if self.picture_blur.as_ref().is_none_or(|(q, _)| *q != quality) {
            let finish = ColorAdjust { brightness: 0.88, saturation: 1.15, ..ColorAdjust::default() };
            // Outermost first: the color finish, then the blurs from the last pass to the first (the innermost, next to the picture).
            let mut effects = vec![UiEffect::color_adjust(finish).ok()];
            effects.extend(quality.passes().iter().rev().map(|(kind, px)| match kind {
                BlurKind::Cheap => UiEffect::fast_blur(*px).ok(),
                // The engine's Gaussian: it samples every texel the kernel spans (a wide one runs on a coarser level of the picture's mips).
                BlurKind::Gaussian => UiEffect::blur(*px).ok(),
            }));
            self.picture_blur = Some((quality, effects));
        }
        let effects = self.picture_blur.as_ref().map(|(_, e)| e.clone()).unwrap_or_default();
        let (bw, bh) = (w * OVERSCAN, h * OVERSCAN);
        let mut at = Floating::new(FloatTarget::Parent);
        at.element_attach_point = AttachPoint::CenterCenter;
        at.parent_attach_point = AttachPoint::CenterCenter;
        at.capture_pointer = false;
        // One nested box per effect, outermost first; the outermost floats over the center of the frame.
        let mut layers = Vec::with_capacity(effects.len());
        for (n, effect) in effects.into_iter().enumerate() {
            let mut d = ElementDesc::new().id(format!("{id}.blur.{n}")).width(Sizing::Fixed(bw)).height(Sizing::Fixed(bh));
            d.effect = effect;
            if n == 0 {
                d = d.floating(Some(at.clone()));
            }
            layers.push(ui.element(&d));
        }
        ui.image(&ElementDesc::new().id(format!("{id}.picture")).width(Sizing::Fixed(bw)).height(Sizing::Fixed(bh)), texture);
        // Closed innermost first, as they were opened.
        while let Some(layer) = layers.pop() {
            drop(layer);
        }
    }

    /// How tall the box of a hidden picture has to be for its words and button: a line of the words is about 20 pixels, and a character
    /// about 8 wide, so the lines are the words' length over the width (a little generous), plus the button and room around them.
    fn hidden_content_height(reason: Option<&Reason>, width: f32) -> f32 {
        let words = reason.map_or_else(|| "Checking this image on your device".to_owned(), Reason::message);
        let per_line = ((width - 24.0) / 8.0).floor().max(8.0) as usize;
        let lines = words.chars().count().div_ceil(per_line).max(1) as f32;
        let button = if reason.is_some() { 36.0 + 10.0 } else { 0.0 };
        // The sign sits behind the words, so it does not add to the height unless it is taller than they are.
        let words_and_button = lines * 20.0 + button + 24.0;
        words_and_button.max(if reason.is_some_and(Reason::warns) { WARNING_SIZE + 24.0 } else { 0.0 })
    }

    /// A picture that is hidden: blurred, with a yellow warning sign over the blur when this device decided (not for a sender's mark), why
    /// written over that, and a button to look anyway (none while it is still being checked). True when the button was pressed.
    pub(super) fn hidden_image(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, picture: Option<(RendererTextureHandle, f32, f32)>, reason: Option<&Reason>) -> bool {
        let (w, h) = picture.map_or((320.0, 200.0), |(_, w, h)| (w.max(240.0), h.max(160.0)));
        // The box is tall enough for what is written in it, whatever the picture's own height: the warning sign, the words (wrapped to the box's
        // width) and the button are drawn over the picture and must not run out of it.
        let h = h.max(Self::hidden_content_height(reason, w));
        let _frame = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(w)).height(Sizing::Fixed(h)).corner_radius(CornerRadius::all(10.0)).background(c(t.raised)).clip(Clip::both()));
        if let Some((texture, _, _)) = picture {
            self.blurred_picture(ui, id, texture, w, h);
        }
        // The yellow warning sign, over the blur and under the words and the button: only when this device decided to hide it (a sender's own
        // mark is just a spoiler). It is a layer of its own, centred, and takes no clicks.
        if reason.is_some_and(Reason::warns) {
            let mut sign = Floating::new(FloatTarget::Parent);
            sign.element_attach_point = AttachPoint::CenterCenter;
            sign.parent_attach_point = AttachPoint::CenterCenter;
            sign.z_index = SIGN_Z;
            sign.capture_pointer = false;
            let _layer = ui.element(&ElementDesc::new().id(format!("{id}.warn")).width(Sizing::Fixed(WARNING_SIZE)).height(Sizing::Fixed(WARNING_SIZE)).align(ChildAlignment::center()).floating(Some(sign)));
            self.icons.draw(ui, &format!("{id}.warn.icon"), Icon::AlertTriangle, [WARNING_YELLOW.x, WARNING_YELLOW.y, WARNING_YELLOW.z, 0.95], WARNING_SIZE);
        }
        // The words and the button, over all of it (the words' own layers are `WORDS_Z`, above the sign).
        let mut at = Floating::new(FloatTarget::Parent);
        at.element_attach_point = AttachPoint::CenterCenter;
        at.parent_attach_point = AttachPoint::CenterCenter;
        at.z_index = WORDS_Z - 10;
        let mut pressed = false;
        let _over = ui.element(&ElementDesc::new().id(format!("{id}.over")).width(Sizing::Fixed(w - 24.0)).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(10).align(ChildAlignment::new(AlignX::Center, AlignY::Center)).floating(Some(at)));
        let words = reason.map_or_else(|| "Checking this image on your device".to_owned(), Reason::message);
        self.outlined_text(ui, &format!("{id}.why"), &words, 15, w - 24.0);
        if reason.is_some() {
            pressed = button(ui, t, &format!("{id}.show"), "Show Spoiler", true);
        }
        pressed
    }

    /// Why the picture of this file is hidden, if it is: the sender's mark, or what this device made of it. `None` shows it.
    /// `Err(())` while the device is still checking.
    pub(super) fn image_reason(&self, file: &cryptiom_client_model::app::FileSnap) -> Result<Option<Reason>, ()> {
        if self.revealed.contains(&file.id) {
            return Ok(None);
        }
        if file.spoiler {
            return Ok(Some(Reason::Sender));
        }
        if !self.censor_level.runs_detector() && !self.censor_gore {
            return Ok(None);
        }
        match self.scans.get(&file.id) {
            Some(verdict) if !verdict.needs_look(self.censor_level, self.censor_gore) => Ok(Reason::of(verdict, self.censor_level, self.censor_gore)),
            _ => Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_client_model::censor::Feature;

    #[test]
    fn a_hidden_picture_is_tall_enough_for_its_words_and_button() {
        let short = ClientView::hidden_content_height(Some(&Reason::Sender), 240.0);
        let long = ClientView::hidden_content_height(Some(&Reason::Detected(vec![Feature::Genitals, Feature::FemaleBreasts, Feature::ExposedButtocks, Feature::SkimpyClothing])), 240.0);
        assert!(long > short, "more words need more room ({short} {long})");
        assert!(long >= 3.0 * 20.0 + 46.0, "{long}");
        assert!(ClientView::hidden_content_height(Some(&Reason::Gore), 240.0) >= WARNING_SIZE, "room for the warning sign");
        assert!(ClientView::hidden_content_height(None, 240.0) > 0.0);
    }
}
