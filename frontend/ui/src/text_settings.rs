//! How text looks: the font of each kind of text, and the size, spacing and color of everything Markdown can express, plus which parts of
//! Markdown are interpreted at all. Kept in a small file on this computer, and applied live.
//!
//! Markdown covers: paragraphs, headings 1 to 6 (with `{#id}` attributes), bold, italic, bold italic, underline, strikethrough, inline
//! code, superscript and subscript, links, bare web addresses, wiki links, footnotes, definition lists, math, smart punctuation, alerts,
//! block quotes, bulleted, numbered and task lists, tables, code blocks (highlighted), rules and images. Each has its own setting here
//! where the drawing engine lets it have one.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// A kind of text that has a font of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FontSlot {
    /// The interface: buttons, names, lists, everything that is not message text.
    Interface,
    /// Message text.
    Body,
    /// Bold, and headings and table headers unless they have a font of their own.
    Bold,
    Italic,
    BoldItalic,
    /// Inline code and code blocks.
    Code,
    Heading,
    Quote,
    Table,
    TableHeader,
    Link,
    ListMarker,
}

impl FontSlot {
    pub const ALL: [FontSlot; 12] = [Self::Interface, Self::Body, Self::Bold, Self::Italic, Self::BoldItalic, Self::Code, Self::Heading, Self::Quote, Self::Table, Self::TableHeader, Self::Link, Self::ListMarker];

    pub fn label(self) -> &'static str {
        match self {
            Self::Interface => "Interface",
            Self::Body => "Message text",
            Self::Bold => "Bold",
            Self::Italic => "Italic",
            Self::BoldItalic => "Bold italic",
            Self::Code => "Code",
            Self::Heading => "Headings",
            Self::Quote => "Quotes and alerts",
            Self::Table => "Table cells",
            Self::TableHeader => "Table headers",
            Self::Link => "Links",
            Self::ListMarker => "List bullets and numbers",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::Interface => "Buttons, names, channel lists, everything outside message text.",
            Self::Body => "The words of a message.",
            Self::Bold => "**bold**, and headings and table headers unless they have their own.",
            Self::Italic => "*italic*.",
            Self::BoldItalic => "***bold and italic*** together.",
            Self::Code => "`inline code` and code blocks.",
            Self::Heading => "# headings. Empty: the bold font.",
            Self::Quote => "> quotes and > [!NOTE] alerts. Empty: the message font.",
            Self::Table => "The cells of a table. Empty: the message font.",
            Self::TableHeader => "The top row of a table. Empty: the bold font.",
            Self::Link => "Link text. Empty: the font of the text around it.",
            Self::ListMarker => "The bullets and numbers of lists. Empty: the message font.",
        }
    }

    /// The id the engine knows this font by (0 is the interface font).
    pub fn font_id(self) -> u16 {
        Self::ALL.iter().position(|s| *s == self).map_or(0, |i| i as u16)
    }

    pub fn bold(self) -> bool {
        matches!(self, Self::Bold | Self::BoldItalic | Self::Heading | Self::TableHeader)
    }

    pub fn italic(self) -> bool {
        matches!(self, Self::Italic | Self::BoldItalic)
    }

    /// Whether an empty choice means "whatever the element uses otherwise" rather than the built-in face.
    pub fn inherits(self) -> bool {
        self.font_id() >= 6
    }
}

/// The colors that can be changed, as RGBA (`0xRRGGBBAA`). `None` keeps the theme's color.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ColorSlot {
    Text,
    /// Quoted text and other quiet text.
    Quiet,
    Link,
    LinkHover,
    LinkVisited,
    LinkPressed,
    CodeBackground,
    QuoteBar,
    Rule,
    TableHeader,
    TableZebra,
    TableBorder,
    Math,
    TaskBox,
    AlertNote,
    AlertTip,
    AlertImportant,
    AlertWarning,
    AlertCaution,
    CodeKeyword,
    CodeString,
    CodeComment,
    CodeNumber,
    CodeType,
    CodeFunction,
    CodePunctuation,
}

impl ColorSlot {
    pub const ALL: [ColorSlot; 26] = [
        Self::Text, Self::Quiet, Self::Link, Self::LinkHover, Self::LinkVisited, Self::LinkPressed, Self::CodeBackground, Self::QuoteBar, Self::Rule, Self::TableHeader, Self::TableZebra,
        Self::TableBorder, Self::Math, Self::TaskBox, Self::AlertNote, Self::AlertTip, Self::AlertImportant, Self::AlertWarning, Self::AlertCaution, Self::CodeKeyword, Self::CodeString,
        Self::CodeComment, Self::CodeNumber, Self::CodeType, Self::CodeFunction, Self::CodePunctuation,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Text => "Message text",
            Self::Quiet => "Quoted text",
            Self::Link => "Links",
            Self::LinkHover => "Link under the pointer",
            Self::LinkVisited => "Link already opened",
            Self::LinkPressed => "Link being pressed",
            Self::CodeBackground => "Code background",
            Self::QuoteBar => "Quote bar",
            Self::Rule => "Rules",
            Self::TableHeader => "Table header background",
            Self::TableZebra => "Table striped rows",
            Self::TableBorder => "Table lines",
            Self::Math => "Math",
            Self::TaskBox => "Checked task box",
            Self::AlertNote => "Alert: note",
            Self::AlertTip => "Alert: tip",
            Self::AlertImportant => "Alert: important",
            Self::AlertWarning => "Alert: warning",
            Self::AlertCaution => "Alert: caution",
            Self::CodeKeyword => "Code: keywords",
            Self::CodeString => "Code: strings",
            Self::CodeComment => "Code: comments",
            Self::CodeNumber => "Code: numbers",
            Self::CodeType => "Code: types",
            Self::CodeFunction => "Code: calls",
            Self::CodePunctuation => "Code: punctuation",
        }
    }

    /// Whether the color may be see-through (backgrounds and lines are).
    pub fn has_alpha(self) -> bool {
        matches!(self, Self::CodeBackground | Self::QuoteBar | Self::Rule | Self::TableHeader | Self::TableZebra | Self::TableBorder)
    }
}

/// The font of one kind of text: an installed family by name, or empty for the built-in one (or, for the later kinds, whatever the
/// element uses otherwise).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontChoice {
    #[serde(default)]
    pub family: String,
    /// The weight, 100 (thin) to 900 (black); 0 is the font's own.
    #[serde(default)]
    pub weight: u16,
}

macro_rules! choice {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $label:expr),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub enum $name {
            #[default]
            $($variant),+
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn label(self) -> &'static str {
                match self { $($name::$variant => $label),+ }
            }

            /// The next choice, wrapping round.
            pub fn next(self) -> Self {
                let i = Self::ALL.iter().position(|c| *c == self).unwrap_or(0);
                Self::ALL.get((i + 1) % Self::ALL.len()).copied().unwrap_or(self)
            }
        }
    };
}

choice!(
    /// When links are underlined.
    UnderlineMode { OnHover => "When the pointer is on them", Always => "Always", Never => "Never" }
);
choice!(
    /// The line drawn under links.
    UnderlineStyle { Solid => "Solid", Dashed => "Dashed", Dotted => "Dotted", Double => "Double" }
);
choice!(
    /// How math is shown.
    MathChoice { Layout => "Laid out (fractions, roots, matrices)", Unicode => "One line of symbols", Source => "As written" }
);
choice!(
    /// How the numbers of numbered lists are written.
    NumberStyle { Decimal => "1. 2. 3.", LowerAlpha => "a. b. c.", UpperAlpha => "A. B. C.", LowerRoman => "i. ii. iii.", UpperRoman => "I. II. III." }
);

pub use cryptiom_constants::frontend::ui::text_settings::SIZE_RANGE;
pub use cryptiom_constants::frontend::ui::text_settings::HEADING_SCALE_RANGE;
pub use cryptiom_constants::frontend::ui::text_settings::GAP_RANGE;
pub use cryptiom_constants::frontend::ui::text_settings::INDENT_RANGE;
pub use cryptiom_constants::frontend::ui::text_settings::DEFAULT_SCALES;

/// The constructs that can be turned off, by the name kept in the settings file, with what to call each in the settings.
pub const FEATURES: [(&str, &str, &str); 21] = [
    ("headings", "Headings", "# Title"),
    ("heading_attributes", "Heading ids", "# Title {#id}"),
    ("emphasis", "Italic", "*text*"),
    ("strong", "Bold", "**text**"),
    ("strikethrough", "Strikethrough", "~~text~~"),
    ("inline_code", "Inline code", "`code`"),
    ("links", "Links", "[text](address)"),
    ("wikilinks", "Wiki links", "[[Page]]"),
    ("images", "Images", "![alt](address)"),
    ("footnotes", "Footnotes", "text[^1]"),
    ("math", "Math", "$x^2$"),
    ("superscript", "Superscript", "x ^2^"),
    ("subscript", "Subscript", "H ~2~ O"),
    ("tables", "Tables", "| a | b |"),
    ("task_lists", "Task lists", "- [ ] item"),
    ("lists", "Lists", "- item  1. item"),
    ("block_quotes", "Quotes", "> quote"),
    ("alerts", "Alerts", "> [!NOTE]"),
    ("code_blocks", "Code blocks", "```code```"),
    ("rules", "Rules", "---"),
    ("definition_lists", "Definition lists", "Term / : meaning"),
];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TextSettings {
    pub interface: FontChoice,
    pub body: FontChoice,
    pub bold: FontChoice,
    pub italic: FontChoice,
    pub bold_italic: FontChoice,
    pub code: FontChoice,
    pub heading: FontChoice,
    pub quote: FontChoice,
    pub table: FontChoice,
    pub table_header: FontChoice,
    pub link: FontChoice,
    pub list_marker: FontChoice,
    /// The color emoji font and the font Chinese, Japanese and Korean text falls back to, by family; empty is the built-in or the first one installed.
    pub emoji_family: String,
    pub cjk_family: String,
    /// More families tried, in this order, for what the fonts before them lack (a script, symbols); each is used only if installed.
    pub extra_families: Vec<String>,
    /// OpenType features (kerning, ligatures, alternates, number styles) are on, and the tags to turn on or off, like `liga, ss01, -calt`; empty is the built-in list.
    pub open_type: bool,
    pub open_type_features: String,
    /// Size of message text, in logical pixels, and the height of a line and the space between letters (0 is the font's own).
    pub size: u16,
    pub line_height: u16,
    pub letter_spacing: u16,
    /// Size of headings 1 to 6 as a multiple of the message text.
    pub heading_scale: [f32; 6],
    /// Space between the blocks of a message (paragraphs, lists, quotes), and how far each list level is indented.
    pub block_gap: u16,
    pub list_indent: u16,
    pub list_item_gap: Option<u16>,
    pub heading_margin_top: Option<u16>,
    pub heading_margin_bottom: Option<u16>,
    pub rule_margin: Option<u16>,
    pub rule_thickness: u16,
    pub quote_padding: u16,
    pub quote_bar_width: u16,
    pub list_marker_gap: u16,
    pub definition_indent: u16,
    pub table_padding_x: u16,
    pub table_padding_y: u16,
    pub code_padding: u16,
    pub code_corner_radius: u16,
    pub code_line_height: u16,
    /// Longest a code block grows before it scrolls (0 is no limit).
    pub code_max_height: u16,
    /// Size of `^sup^` and `~sub~` text as a fraction of the line, in percent.
    pub script_percent: u16,
    /// Colors by `ColorSlot` order; `None` or missing is the theme's. (Saved files from before the spelling changed call this `colours`.)
    #[serde(alias = "colours")]
    pub colors: Vec<Option<u32>>,
    /// Format messages as Markdown. Off shows them exactly as typed.
    pub markdown: bool,
    /// Names (see [`FEATURES`]) of constructs that are left as written.
    pub features_off: Vec<String>,
    /// `__text__` is underlined instead of bold.
    pub underline_syntax: bool,
    /// `||text||` is hidden until clicked.
    pub spoilers: bool,
    /// Fetch a preview of the first link in a message from the website itself (the site learns this computer's address).
    pub link_previews: bool,
    /// Fetch the pictures a message names in its Markdown (`![alt](address)`) from the website itself (the site learns this computer's address). They are
    /// looked at on this computer like any picture and hidden by the same settings.
    pub web_images: bool,
    pub smart_punctuation: bool,
    /// Web addresses typed in a message become links.
    pub autolink: bool,
    /// A line break in a message stays a line break.
    pub keep_line_breaks: bool,
    /// Superscripts and subscripts as Unicode characters where there are some, instead of smaller raised or lowered text.
    pub unicode_scripts: bool,
    pub math: MathChoice,
    pub link_underline: UnderlineMode,
    pub link_underline_style: UnderlineStyle,
    pub link_tooltips: bool,
    pub number_style: NumberStyle,
    /// The bullet of each list level, cycling: one character each.
    pub bullets: String,
    pub highlight_code: bool,
    pub code_language_label: bool,
    pub code_copy_button: bool,
    pub code_line_numbers: bool,
    pub code_wrap: bool,
}

impl Default for TextSettings {
    fn default() -> Self {
        Self {
            interface: FontChoice::default(),
            body: FontChoice::default(),
            bold: FontChoice::default(),
            italic: FontChoice::default(),
            bold_italic: FontChoice::default(),
            code: FontChoice::default(),
            heading: FontChoice::default(),
            quote: FontChoice::default(),
            table: FontChoice::default(),
            table_header: FontChoice::default(),
            link: FontChoice::default(),
            list_marker: FontChoice::default(),
            emoji_family: String::new(),
            cjk_family: String::new(),
            extra_families: Vec::new(),
            open_type: true,
            open_type_features: String::new(),
            size: 15,
            line_height: 0,
            letter_spacing: 0,
            heading_scale: DEFAULT_SCALES,
            block_gap: 4,
            list_indent: 20,
            list_item_gap: None,
            heading_margin_top: None,
            heading_margin_bottom: None,
            rule_margin: None,
            rule_thickness: 1,
            quote_padding: 12,
            quote_bar_width: 3,
            list_marker_gap: 6,
            definition_indent: 20,
            table_padding_x: 12,
            table_padding_y: 6,
            code_padding: 10,
            code_corner_radius: 6,
            code_line_height: 0,
            code_max_height: 360,
            script_percent: 70,
            colors: Vec::new(),
            markdown: true,
            features_off: Vec::new(),
            underline_syntax: true,
            spoilers: true,
            link_previews: true,
            web_images: false,
            smart_punctuation: false,
            autolink: true,
            keep_line_breaks: true,
            unicode_scripts: false,
            math: MathChoice::Layout,
            link_underline: UnderlineMode::OnHover,
            link_underline_style: UnderlineStyle::Solid,
            link_tooltips: true,
            number_style: NumberStyle::Decimal,
            bullets: "\u{2022}\u{25E6}\u{25AA}".to_owned(),
            highlight_code: true,
            code_language_label: true,
            code_copy_button: true,
            code_line_numbers: false,
            code_wrap: true,
        }
    }
}

fn bump(value: u16, d: i32, step: i32, range: (u16, u16)) -> u16 {
    (i32::from(value) + step * d).clamp(i32::from(range.0), i32::from(range.1)) as u16
}

fn bump_option(value: Option<u16>, d: i32, step: i32, range: (u16, u16)) -> Option<u16> {
    // Below the lowest value is "automatic".
    match value {
        None if d > 0 => Some(range.0),
        None => None,
        Some(v) if d < 0 && v <= range.0 => None,
        Some(v) => Some(bump(v, d, step, range)),
    }
}

/// One number the person can step up and down: what to call it, how to show it, and how to move it.
pub struct Stepper {
    pub id: &'static str,
    pub label: &'static str,
    pub show: fn(&TextSettings) -> String,
    pub step: fn(&mut TextSettings, i32),
}

fn auto(value: Option<u16>) -> String {
    value.map_or_else(|| "auto".to_owned(), |v| v.to_string())
}

fn zero_is(value: u16, word: &str) -> String {
    if value == 0 { word.to_owned() } else { value.to_string() }
}

/// Every size and spacing, in the order the settings show them.
pub fn steppers() -> Vec<Stepper> {
    vec![
        Stepper { id: "size", label: "Message text size", show: |s| s.size.to_string(), step: |s, d| s.size = bump(s.size, d, 1, SIZE_RANGE) },
        Stepper { id: "line_height", label: "Line height", show: |s| zero_is(s.line_height, "font's own"), step: |s, d| s.line_height = bump(s.line_height, d, 1, (0, 80)) },
        Stepper { id: "letter_spacing", label: "Space between letters", show: |s| s.letter_spacing.to_string(), step: |s, d| s.letter_spacing = bump(s.letter_spacing, d, 1, (0, 8)) },
        Stepper { id: "block_gap", label: "Space between paragraphs", show: |s| s.block_gap.to_string(), step: |s, d| s.block_gap = bump(s.block_gap, d, 1, GAP_RANGE) },
        Stepper { id: "heading_top", label: "Space above headings", show: |s| auto(s.heading_margin_top), step: |s, d| s.heading_margin_top = bump_option(s.heading_margin_top, d, 1, GAP_RANGE) },
        Stepper { id: "heading_bottom", label: "Space below headings", show: |s| auto(s.heading_margin_bottom), step: |s, d| s.heading_margin_bottom = bump_option(s.heading_margin_bottom, d, 1, GAP_RANGE) },
        Stepper { id: "list_indent", label: "List indent", show: |s| s.list_indent.to_string(), step: |s, d| s.list_indent = bump(s.list_indent, d, 2, INDENT_RANGE) },
        Stepper { id: "list_gap", label: "Space between list items", show: |s| auto(s.list_item_gap), step: |s, d| s.list_item_gap = bump_option(s.list_item_gap, d, 1, GAP_RANGE) },
        Stepper { id: "marker_gap", label: "Space after bullets and numbers", show: |s| s.list_marker_gap.to_string(), step: |s, d| s.list_marker_gap = bump(s.list_marker_gap, d, 1, (0, 24)) },
        Stepper { id: "quote_padding", label: "Quote indent", show: |s| s.quote_padding.to_string(), step: |s, d| s.quote_padding = bump(s.quote_padding, d, 2, (0, 48)) },
        Stepper { id: "quote_bar", label: "Quote bar width", show: |s| s.quote_bar_width.to_string(), step: |s, d| s.quote_bar_width = bump(s.quote_bar_width, d, 1, (1, 12)) },
        Stepper { id: "definition_indent", label: "Definition indent", show: |s| s.definition_indent.to_string(), step: |s, d| s.definition_indent = bump(s.definition_indent, d, 2, (0, 60)) },
        Stepper { id: "rule_thickness", label: "Rule thickness", show: |s| s.rule_thickness.to_string(), step: |s, d| s.rule_thickness = bump(s.rule_thickness, d, 1, (1, 8)) },
        Stepper { id: "rule_margin", label: "Space around rules", show: |s| auto(s.rule_margin), step: |s, d| s.rule_margin = bump_option(s.rule_margin, d, 1, GAP_RANGE) },
        Stepper { id: "table_x", label: "Table cell padding, across", show: |s| s.table_padding_x.to_string(), step: |s, d| s.table_padding_x = bump(s.table_padding_x, d, 1, (0, 32)) },
        Stepper { id: "table_y", label: "Table cell padding, down", show: |s| s.table_padding_y.to_string(), step: |s, d| s.table_padding_y = bump(s.table_padding_y, d, 1, (0, 32)) },
        Stepper { id: "code_padding", label: "Code block padding", show: |s| s.code_padding.to_string(), step: |s, d| s.code_padding = bump(s.code_padding, d, 1, (0, 32)) },
        Stepper { id: "code_corner", label: "Code block corners", show: |s| s.code_corner_radius.to_string(), step: |s, d| s.code_corner_radius = bump(s.code_corner_radius, d, 1, (0, 24)) },
        Stepper { id: "code_line", label: "Code line height", show: |s| zero_is(s.code_line_height, "font's own"), step: |s, d| s.code_line_height = bump(s.code_line_height, d, 1, (0, 80)) },
        Stepper { id: "code_height", label: "Longest a code block grows", show: |s| zero_is(s.code_max_height, "no limit"), step: |s, d| s.code_max_height = bump(s.code_max_height, d, 40, (0, 1200)) },
        Stepper { id: "script_size", label: "Superscript and subscript size (%)", show: |s| s.script_percent.to_string(), step: |s, d| s.script_percent = bump(s.script_percent, d, 5, (40, 100)) },
    ]
}

/// One setting with two states.
pub struct Toggle {
    pub id: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub get: fn(&TextSettings) -> bool,
    pub flip: fn(&mut TextSettings),
}

/// Every on and off setting that is not a Markdown construct.
pub fn toggles() -> Vec<Toggle> {
    vec![
        Toggle { id: "underline_syntax", label: "Underline", hint: "__text__ is underlined (otherwise bold)", get: |s| s.underline_syntax, flip: |s| s.underline_syntax = !s.underline_syntax },
        Toggle { id: "spoilers", label: "Spoilers", hint: "||text|| is hidden until you click it", get: |s| s.spoilers, flip: |s| s.spoilers = !s.spoilers },
        Toggle { id: "web_images", label: "Pictures from the web", hint: "Show a picture a message names as ![text](address). This computer asks the website for it, so the site learns your address and that you opened the message. Pictures are checked on this computer like any other, and any kind the engine can read is shown, animated ones included", get: |s| s.web_images, flip: |s| s.web_images = !s.web_images },
        Toggle { id: "link_previews", label: "Link embeds", hint: "Show a card with the title, description, color and picture a web page gives about itself (its Open Graph and Twitter card tags) under a message with a link, as Discord does. This computer asks the website for the page, so the site learns your address and that you opened the message", get: |s| s.link_previews, flip: |s| s.link_previews = !s.link_previews },
        Toggle { id: "smart", label: "Smart punctuation", hint: "\"quotes\", -- and ... become curly quotes, dashes and an ellipsis", get: |s| s.smart_punctuation, flip: |s| s.smart_punctuation = !s.smart_punctuation },
        Toggle { id: "autolink", label: "Make web addresses links", hint: "https://... and www... typed in a message", get: |s| s.autolink, flip: |s| s.autolink = !s.autolink },
        Toggle { id: "breaks", label: "Keep line breaks", hint: "A new line in a message starts a new line", get: |s| s.keep_line_breaks, flip: |s| s.keep_line_breaks = !s.keep_line_breaks },
        Toggle { id: "unicode_scripts", label: "Superscripts as symbols", hint: "Use ² ₂ characters where they exist", get: |s| s.unicode_scripts, flip: |s| s.unicode_scripts = !s.unicode_scripts },
        Toggle { id: "link_tooltips", label: "Link titles", hint: "Show [text](address \"title\") when the pointer rests on a link", get: |s| s.link_tooltips, flip: |s| s.link_tooltips = !s.link_tooltips },
        Toggle { id: "highlight", label: "Color code", hint: "Syntax colors in code blocks", get: |s| s.highlight_code, flip: |s| s.highlight_code = !s.highlight_code },
        Toggle { id: "code_label", label: "Name the language", hint: "A label on code blocks", get: |s| s.code_language_label, flip: |s| s.code_language_label = !s.code_language_label },
        Toggle { id: "code_copy", label: "Copy button", hint: "On code blocks", get: |s| s.code_copy_button, flip: |s| s.code_copy_button = !s.code_copy_button },
        Toggle { id: "code_numbers", label: "Line numbers", hint: "In code blocks", get: |s| s.code_line_numbers, flip: |s| s.code_line_numbers = !s.code_line_numbers },
        Toggle { id: "code_wrap", label: "Wrap long code lines", hint: "Off: they scroll sideways", get: |s| s.code_wrap, flip: |s| s.code_wrap = !s.code_wrap },
    ]
}

impl TextSettings {
    pub fn font(&self, slot: FontSlot) -> &FontChoice {
        match slot {
            FontSlot::Interface => &self.interface,
            FontSlot::Body => &self.body,
            FontSlot::Bold => &self.bold,
            FontSlot::Italic => &self.italic,
            FontSlot::BoldItalic => &self.bold_italic,
            FontSlot::Code => &self.code,
            FontSlot::Heading => &self.heading,
            FontSlot::Quote => &self.quote,
            FontSlot::Table => &self.table,
            FontSlot::TableHeader => &self.table_header,
            FontSlot::Link => &self.link,
            FontSlot::ListMarker => &self.list_marker,
        }
    }

    pub fn font_mut(&mut self, slot: FontSlot) -> &mut FontChoice {
        match slot {
            FontSlot::Interface => &mut self.interface,
            FontSlot::Body => &mut self.body,
            FontSlot::Bold => &mut self.bold,
            FontSlot::Italic => &mut self.italic,
            FontSlot::BoldItalic => &mut self.bold_italic,
            FontSlot::Code => &mut self.code,
            FontSlot::Heading => &mut self.heading,
            FontSlot::Quote => &mut self.quote,
            FontSlot::Table => &mut self.table,
            FontSlot::TableHeader => &mut self.table_header,
            FontSlot::Link => &mut self.link,
            FontSlot::ListMarker => &mut self.list_marker,
        }
    }

    pub fn color(&self, slot: ColorSlot) -> Option<u32> {
        self.colors.get(slot as usize).copied().flatten()
    }

    pub fn set_color(&mut self, slot: ColorSlot, value: Option<u32>) {
        let i = slot as usize;
        if self.colors.len() <= i {
            self.colors.resize(i + 1, None);
        }
        if let Some(c) = self.colors.get_mut(i) {
            *c = value;
        }
    }

    /// Whether a Markdown construct is interpreted.
    pub fn feature_on(&self, name: &str) -> bool {
        !self.features_off.iter().any(|f| f == name)
    }

    pub fn set_feature(&mut self, name: &str, on: bool) {
        self.features_off.retain(|f| f != name);
        if !on && FEATURES.iter().any(|(n, ..)| *n == name) {
            self.features_off.push(name.to_owned());
        }
    }

    /// Brings every number into its range, so a damaged or hand-edited file cannot make text unreadable or enormous.
    pub fn clamped(mut self) -> Self {
        self.size = self.size.clamp(SIZE_RANGE.0, SIZE_RANGE.1);
        for slot in FontSlot::ALL {
            let font = self.font_mut(slot);
            font.weight = if font.weight == 0 { 0 } else { font.weight.clamp(100, 900) };
        }
        self.open_type_features = self.open_type_features.chars().take(400).collect();
        for s in &mut self.heading_scale {
            *s = if s.is_finite() { s.clamp(HEADING_SCALE_RANGE.0, HEADING_SCALE_RANGE.1) } else { 1.0 };
        }
        self.block_gap = self.block_gap.clamp(GAP_RANGE.0, GAP_RANGE.1);
        self.list_indent = self.list_indent.clamp(INDENT_RANGE.0, INDENT_RANGE.1);
        self.line_height = self.line_height.min(80);
        self.letter_spacing = self.letter_spacing.min(8);
        self.rule_thickness = self.rule_thickness.clamp(1, 8);
        self.quote_padding = self.quote_padding.min(48);
        self.quote_bar_width = self.quote_bar_width.clamp(1, 12);
        self.list_marker_gap = self.list_marker_gap.min(24);
        self.definition_indent = self.definition_indent.min(60);
        self.table_padding_x = self.table_padding_x.min(32);
        self.table_padding_y = self.table_padding_y.min(32);
        self.code_padding = self.code_padding.min(32);
        self.code_corner_radius = self.code_corner_radius.min(24);
        self.code_line_height = self.code_line_height.min(80);
        self.code_max_height = self.code_max_height.min(1200);
        self.script_percent = self.script_percent.clamp(40, 100);
        for m in [&mut self.list_item_gap, &mut self.heading_margin_top, &mut self.heading_margin_bottom, &mut self.rule_margin] {
            *m = m.map(|v| v.min(GAP_RANGE.1));
        }
        self.colors.truncate(ColorSlot::ALL.len());
        self.features_off.retain(|f| FEATURES.iter().any(|(n, ..)| n == f));
        if self.bullets.chars().count() == 0 || self.bullets.chars().count() > 12 {
            self.bullets = Self::default().bullets;
        }
        self
    }
}

/// Everything kept between runs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    /// The theme's name.
    pub theme: String,
    pub text: TextSettings,
    /// Servers (by id) whose typing indicator is turned off. Everything is shown unless listed here.
    pub typing_hidden: Vec<String>,
    /// How much this device hides on its own, by name (see `cryptiom_client_model::censor::Level`).
    pub censor: String,
    /// Whether gore is hidden. It is, unless it was turned off.
    pub hide_gore: bool,
    /// Servers (by id) where a reply does not ping the person it answers unless the person turns that on for that reply. Replies ping
    /// everywhere else, as they do in Discord.
    pub reply_ping_off: Vec<String>,
    /// The time zone times are shown in: `system`, `utc`, or a fixed offset in minutes like `+150` or `-480`.
    pub zone: String,
    /// Minutes without a click, key or scroll after which the app goes back to the passphrase; 0 is never.
    pub autolock_minutes: u32,
    /// Which way the crowns in the member list face, by name (see `cryptiom_client_model::app::CrownFacing`).
    pub crown_facing: String,
    /// How hidden pictures are blurred, by name (see `cryptiom_client_model::censor::BlurQuality`).
    pub blur: String,
    /// How dates and times are written on messages older than a day.
    pub displayed_time: cryptiom_client_model::displayed_time::DisplayedTime,
    /// Where sound goes (interface, voice, media, microphone) and how loud each person in a call is.
    pub audio: cryptiom_client_model::audio::Audio,
    /// The camera, and how its picture is encoded and sent in a call.
    pub video: cryptiom_client_model::video::Video,
    /// Which graphics API and card the window draws with, the frame limit, HDR and how text and icons are rasterised.
    pub graphics: cryptiom_client_model::graphics::GraphicsSettings,
}

/// A zone as saved, and back. An unreadable one is the computer's own.
pub fn zone_from_key(key: &str) -> cryptiom_client_model::app::Zone {
    use cryptiom_client_model::app::Zone;
    match key {
        "utc" => Zone::Utc,
        k => k.parse::<i32>().ok().filter(|m| (-14 * 60..=14 * 60).contains(m)).map_or(Zone::System, Zone::Fixed),
    }
}

pub fn zone_key(zone: cryptiom_client_model::app::Zone) -> String {
    use cryptiom_client_model::app::Zone;
    match zone {
        Zone::System => "system".to_owned(),
        Zone::Utc => "utc".to_owned(),
        Zone::Fixed(m) => format!("{m:+}"),
    }
}

impl Default for Saved {
    fn default() -> Self {
        Self { theme: String::new(), text: TextSettings::default(), typing_hidden: Vec::new(), censor: cryptiom_client_model::censor::Level::default().key().to_owned(), hide_gore: true, reply_ping_off: Vec::new(), zone: "system".to_owned(), autolock_minutes: 0, crown_facing: cryptiom_client_model::app::CrownFacing::default().key().to_owned(), blur: cryptiom_client_model::censor::BlurQuality::default().key().to_owned(), displayed_time: Default::default(), audio: Default::default(), video: Default::default(), graphics: Default::default() }
    }
}

/// Cryptiom's own folder under the user's configuration directory: `$XDG_CONFIG_HOME` or `~/.config` on Linux and macOS, `%APPDATA%` on Windows
/// (where `HOME` is normally not set).
fn config_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))).or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))?;
    Some(base.join("cryptiom"))
}

/// Where the settings file is: `cryptiom/appearance.json` under the user's configuration directory.
pub fn path() -> Option<PathBuf> {
    Some(config_dir()?.join("appearance.json"))
}

/// Where the person's own themes live: `cryptiom/themes` beside the settings file. Every `.json` theme file in it is offered in the theme list.
pub fn themes_dir() -> Option<PathBuf> {
    Some(config_dir()?.join("themes"))
}

use cryptiom_constants::frontend::ui::text_settings::MAX_THEME_FILE;
use cryptiom_constants::frontend::ui::text_settings::MAX_THEMES;

/// Every built-in theme, then the person's own from the themes folder (made if it is not there yet, so it can be found), in file-name order.
/// A file that cannot be read, is not a theme, or names a theme that is already listed is skipped, and the reason is logged.
pub fn load_themes() -> Vec<cryptiom_client_model::theme::Theme> {
    let mut all = cryptiom_client_model::theme::builtin();
    let Some(dir) = themes_dir() else { return all };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::warn!(error = %e, folder = %dir.display(), "could not make the themes folder");
        return all;
    }
    let mut files: Vec<PathBuf> = match std::fs::read_dir(&dir) {
        Ok(entries) => entries.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("json"))).collect(),
        Err(e) => {
            tracing::warn!(error = %e, folder = %dir.display(), "could not read the themes folder");
            return all;
        }
    };
    files.sort();
    let mut names: std::collections::HashSet<String> = all.iter().map(|t| t.name.clone()).collect();
    for file in files.into_iter().take(MAX_THEMES) {
        if std::fs::metadata(&file).map_or(true, |m| !m.is_file() || m.len() > MAX_THEME_FILE) {
            tracing::warn!(file = %file.display(), "skipped a theme file that is not a file or is too big");
            continue;
        }
        let theme = match std::fs::read_to_string(&file).map_err(|e| e.to_string()).and_then(|json| cryptiom_client_model::theme::Theme::from_json(&json)) {
            Ok(theme) => theme,
            Err(e) => {
                tracing::warn!(error = %e, file = %file.display(), "skipped a theme file that could not be read");
                continue;
            }
        };
        if theme.name.trim().is_empty() || !names.insert(theme.name.clone()) {
            tracing::warn!(file = %file.display(), name = %theme.name, "skipped a theme with no name or one that is already listed");
            continue;
        }
        all.push(theme);
    }
    all
}

/// Writes a theme into the themes folder as `<name>.json` (anything in the name that is not a letter, digit, space, dash or underscore is
/// dropped from the file name), and returns where it went.
pub fn export_theme(theme: &cryptiom_client_model::theme::Theme) -> Result<PathBuf, String> {
    let dir = themes_dir().ok_or("there is no configuration folder on this computer")?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("could not make the themes folder: {e}"))?;
    let stem: String = theme.name.chars().filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_')).collect();
    let file = dir.join(format!("{}.json", if stem.trim().is_empty() { "theme" } else { stem.trim() }));
    std::fs::write(&file, theme.to_json()).map_err(|e| format!("could not write the theme: {e}"))?;
    Ok(file)
}

/// Reads the saved settings; a missing file gives the defaults, and a damaged one is reported and ignored.
pub fn load() -> Saved {
    let Some(path) = path() else { return Saved::default() };
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<Saved>(&bytes) {
            Ok(mut saved) => {
                saved.text = saved.text.clamped();
                saved
            }
            Err(e) => {
                tracing::warn!(error = %e, file = %path.display(), "the saved appearance settings are damaged; using the defaults");
                Saved::default()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved::default(),
        Err(e) => {
            tracing::warn!(error = %e, file = %path.display(), "could not read the saved appearance settings; using the defaults");
            Saved::default()
        }
    }
}

/// What the writer thread is asked to do with the settings file.
enum Write {
    Save(Box<Saved>),
    /// All of one account's settings.
    Account(String, Box<Saved>),
    Erase,
}

/// Writes the settings file: the whole file beside the old one and moved over it, so a crash never leaves half a settings file.
fn write_file(saved: &Saved) {
    let Some(path) = path() else { return };
    let write = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_vec_pretty(saved).map_err(std::io::Error::other)?;
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, json)?;
        std::fs::rename(&temp, &path)
    };
    if let Err(e) = write() {
        tracing::warn!(error = %e, file = %path.display(), "could not save the appearance settings");
    }
}

fn remove_file() {
    if let Some(path) = path() {
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("json.tmp"));
    }
    // The sound settings of every account go with it.
    if let Some(dir) = config_dir() {
        let _ = std::fs::remove_dir_all(dir.join("accounts"));
    }
}

/// Where one account's settings are: `cryptiom/accounts/<account>/settings.json` beside the computer's own file. The settings are the account's, not this computer's: the theme and
/// fonts, the time zone and date format, what is hidden and how, the auto-lock, the graphics, the sound devices and each person's volume. (`appearance.json` is what this
/// computer last used: it is how the sign-in screen looks, and where an account with no file of its own starts from.) The account's name for itself on this computer is made
/// safe to be a folder.
fn account_path(account: &str) -> Option<PathBuf> {
    Some(config_dir()?.join("accounts").join(safe_folder_name(account)?).join("settings.json"))
}

/// An account's name for itself as a folder name: letters, digits, `-` and `_` kept, anything else (a path separator, a dot) made `_`, so it cannot name a place outside.
fn safe_folder_name(account: &str) -> Option<String> {
    let safe: String = account.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    (!safe.is_empty()).then_some(safe)
}

/// The settings kept for `account`, if it has any (an account that never changed them has none).
pub fn load_for(account: &str) -> Option<Saved> {
    let path = account_path(account)?;
    match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<Saved>(&text) {
            Ok(mut saved) => {
                saved.graphics = saved.graphics.clamped();
                Some(saved)
            }
            Err(e) => {
                tracing::warn!(error = %e, file = %path.display(), "this account's saved settings are damaged; they are not used");
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::warn!(error = %e, file = %path.display(), "could not read this account's saved settings");
            None
        }
    }
}

fn write_account(account: &str, saved: &Saved) {
    let Some(path) = account_path(account) else { return };
    let write = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_vec_pretty(saved).map_err(std::io::Error::other)?;
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, json)?;
        std::fs::rename(&temp, &path)
    };
    if let Err(e) = write() {
        tracing::warn!(error = %e, file = %path.display(), "could not save this account's settings");
    }
}

/// Saves `account`'s settings, on the writer thread (it returns at once).
pub fn save_for(account: &str, saved: &Saved) {
    if account.is_empty() {
        return;
    }
    match writer() {
        Some(w) => {
            let _ = w.send(Write::Account(account.to_owned(), Box::new(saved.clone())));
        }
        None => write_account(account, saved),
    }
}

/// The thread that does the writing, so the window never waits on a disk. It takes whatever has piled up while it was writing and does only the last of it
/// (a slider being dragged saves many times a second; only where it ended up matters), in the order things were asked.
fn writer() -> Option<&'static std::sync::mpsc::Sender<Write>> {
    static WRITER: std::sync::OnceLock<Option<std::sync::mpsc::Sender<Write>>> = std::sync::OnceLock::new();
    WRITER
        .get_or_init(|| {
            let (send, receive) = std::sync::mpsc::channel::<Write>();
            let started = std::thread::Builder::new().name("settings-writer".into()).spawn(move || {
                while let Ok(first) = receive.recv() {
                    // Everything that has piled up: of each kind only the last counts (an account's sound settings, the appearance file), but an erase drops what was asked
                    // before it, so a save asked for just before cannot bring a wiped file back.
                    let (mut save, mut erase, mut accounts): (Option<Box<Saved>>, bool, std::collections::HashMap<String, Box<Saved>>) = (None, false, std::collections::HashMap::new());
                    let mut take = |message: Write| match message {
                        Write::Save(saved) => save = Some(saved),
                        Write::Account(account, settings) => {
                            accounts.insert(account, settings);
                        }
                        Write::Erase => {
                            save = None;
                            accounts.clear();
                            erase = true;
                        }
                    };
                    take(first);
                    while let Ok(newer) = receive.try_recv() {
                        take(newer);
                    }
                    if erase {
                        remove_file();
                    }
                    if let Some(saved) = save {
                        write_file(&saved);
                    }
                    for (account, settings) in accounts {
                        write_account(&account, &settings);
                    }
                }
            });
            started.ok().map(|_| send)
        })
        .as_ref()
}

/// Saves them, on another thread: this returns at once. Failing to is reported in the log, not fatal: the settings still apply until the program closes.
pub fn save(saved: &Saved) {
    match writer() {
        Some(w) => {
            let _ = w.send(Write::Save(Box::new(saved.clone())));
        }
        // No thread to be had: the one that asked writes it.
        None => write_file(saved),
    }
}

/// Deletes the saved settings (the duress wipe: the app is a fresh install, with nothing of how it was set up). The file goes at once, and anything still
/// waiting to be written is dropped, so a save asked for just before cannot bring it back.
pub fn erase() {
    remove_file();
    if let Some(w) = writer() {
        let _ = w.send(Write::Erase);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_accounts_settings_live_in_a_folder_that_cannot_name_another_place() {
        assert_eq!(safe_folder_name("profile-2").as_deref(), Some("profile-2"));
        assert_eq!(safe_folder_name("../../etc/passwd").as_deref(), Some("______etc_passwd"));
        assert_eq!(safe_folder_name("a b/c").as_deref(), Some("a_b_c"));
        assert_eq!(safe_folder_name(""), None, "no account, no file");
    }

    #[test]
    fn settings_survive_a_round_trip_and_unknown_or_missing_fields_do_not_matter() {
        let mut s = TextSettings::default();
        s.body.family = "Noto Serif".into();
        s.size = 18;
        s.heading_scale[0] = 2.2;
        s.set_color(ColorSlot::Link, Some(0x33AAFFFF));
        s.set_feature("math", false);
        s.link_underline = UnderlineMode::Always;
        let saved = Saved { theme: "Midnight".into(), text: s.clone(), ..Saved::default() };
        let json = serde_json::to_string(&saved).unwrap();
        assert_eq!(serde_json::from_str::<Saved>(&json).unwrap(), saved);
        // A file from an older version, with fields missing, still loads; so does one with extras.
        let old: Saved = serde_json::from_str(r#"{"theme":"Dark","future":1,"text":{"size":17,"colors":[null,null,305419896]}}"#).unwrap();
        // A file written before the spelling changed still loads its colors.
        let older: Saved = serde_json::from_str(r#"{"text":{"colours":[null,null,305419896]}}"#).unwrap();
        assert_eq!(older.text.colors.get(2).copied().flatten(), Some(305419896));
        assert_eq!((old.text.size, old.text.markdown, old.text.heading_scale), (17, true, DEFAULT_SCALES));
        assert_eq!(old.text.color(ColorSlot::Link), Some(305_419_896));
        assert_eq!(serde_json::from_str::<Saved>("{}").unwrap(), Saved::default());
    }

    #[test]
    fn numbers_are_kept_in_range() {
        let wild = TextSettings { size: 900, heading_scale: [f32::NAN, 99.0, 0.0, 1.0, -3.0, 1.5], block_gap: 999, list_indent: 0, code_max_height: 60_000, script_percent: 0, bullets: String::new(), features_off: vec!["nonsense".into(), "math".into()], colors: vec![None; 99], ..TextSettings::default() }.clamped();
        assert_eq!((wild.size, wild.block_gap, wild.list_indent, wild.code_max_height, wild.script_percent), (32, 32, 8, 1200, 40));
        assert_eq!(wild.heading_scale, [1.0, 3.0, 0.8, 1.0, 0.8, 1.5]);
        assert_eq!(wild.features_off, ["math"]);
        assert_eq!(wild.colors.len(), ColorSlot::ALL.len());
        assert!(!wild.bullets.is_empty());
    }

    #[test]
    fn every_slot_has_its_own_font_id_and_color_index() {
        let ids: Vec<u16> = FontSlot::ALL.iter().map(|s| s.font_id()).collect();
        assert_eq!(ids, (0..12).collect::<Vec<u16>>());
        let mut s = TextSettings::default();
        for (i, slot) in ColorSlot::ALL.iter().enumerate() {
            s.set_color(*slot, Some(i as u32));
        }
        assert_eq!(ColorSlot::ALL.map(|c| s.color(c)).iter().enumerate().filter(|(i, c)| **c == Some(*i as u32)).count(), ColorSlot::ALL.len());
        s.font_mut(FontSlot::Code).family = "Fira Code".into();
        assert_eq!(s.font(FontSlot::Code).family, "Fira Code");
        assert!(FontSlot::BoldItalic.bold() && FontSlot::BoldItalic.italic() && !FontSlot::Body.bold());
        assert!(FontSlot::Heading.inherits() && !FontSlot::Code.inherits());
    }

    #[test]
    fn steppers_stay_in_range_and_automatic_is_below_the_lowest() {
        let mut s = TextSettings::default();
        for st in steppers() {
            for _ in 0..2000 {
                (st.step)(&mut s, 1);
            }
            for _ in 0..4000 {
                (st.step)(&mut s, -1);
            }
            assert!(!(st.show)(&s).is_empty(), "{}", st.id);
        }
        assert_eq!(s.clone().clamped(), s, "no stepper can leave the range");
        assert_eq!(s.heading_margin_top, None);
        (steppers().iter().find(|x| x.id == "heading_top").unwrap().step)(&mut s, 1);
        assert_eq!(s.heading_margin_top, Some(GAP_RANGE.0));
    }

    #[test]
    fn features_toggle_by_name_and_choices_cycle() {
        let mut s = TextSettings::default();
        assert!(s.feature_on("math"));
        s.set_feature("math", false);
        s.set_feature("not a feature", false);
        assert!(!s.feature_on("math") && s.features_off == ["math"]);
        s.set_feature("math", true);
        assert!(s.features_off.is_empty());
        assert_eq!(UnderlineMode::OnHover.next(), UnderlineMode::Always);
        assert_eq!(UnderlineMode::Never.next(), UnderlineMode::OnHover);
        let mut t = TextSettings::default();
        for tg in toggles() {
            let before = (tg.get)(&t);
            (tg.flip)(&mut t);
            assert_ne!(before, (tg.get)(&t), "{}", tg.id);
        }
    }
}
