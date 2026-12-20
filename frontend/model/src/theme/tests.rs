//! Tests of themes and their colours.

use super::*;

#[test]
fn body_text_is_readable_on_every_surface() {
    for t in builtin() {
        // The original four hold themselves to AAA; Catppuccin keeps its published colors, which meet AA.
        let wanted = if t.name.starts_with("Catppuccin") { 4.5 } else { 7.0 };
        for bg in [t.rail, t.sidebar, t.surface, t.raised] {
            assert!(contrast(t.text, bg) >= wanted, "{}: text on a surface is under {wanted}", t.name);
        }
        assert!(contrast(t.accent_text, t.accent) >= 3.0, "{}: accent label unreadable", t.name);
    }
}

#[test]
fn the_dot_and_tick_in_a_chosen_selector_are_easy_to_see_in_every_theme() {
    for t in builtin() {
        // A round choice is a ring on the page with a dot inside, both drawn straight on the background (the row's own, or the hover
        // color when the pointer is over it), so the dot must stand out from every background it can sit on. It is the ring's color.
        for (what, bg) in [("rail", t.rail), ("sidebar", t.sidebar), ("surface", t.surface), ("raised", t.raised), ("hover", t.hover)] {
            assert!(contrast(t.selector_dot, bg) >= 3.0, "{}: the dot of a round choice blends into the {what} ({:.2})", t.name, contrast(t.selector_dot, bg));
            assert!(contrast(t.selector_checked, bg) >= 3.0, "{}: a chosen selector blends into the {what} ({:.2})", t.name, contrast(t.selector_checked, bg));
        }
        // A checkbox is a filled box: its tick against the fill.
        assert!(contrast(t.selector_tick, t.selector_checked) >= 4.5, "{}: the tick hides on its fill ({:.2})", t.name, contrast(t.selector_tick, t.selector_checked));
        // An empty one can be found on the surface and on a raised panel.
        for bg in [t.surface, t.raised] {
            assert!(contrast(t.selector_idle, bg) >= 1.5, "{}: an empty selector disappears ({:.2})", t.name, contrast(t.selector_idle, bg));
        }
    }
}

#[test]
fn every_theme_has_every_color_and_names_are_unique() {
    let all = builtin();
    let names: std::collections::HashSet<_> = all.iter().map(|t| t.name.clone()).collect();
    assert_eq!(names.len(), all.len());
    assert!(names.contains("Catppuccin Latte") && names.contains("Catppuccin Frappé") && names.contains("Catppuccin Macchiato") && names.contains("Catppuccin Mocha"));
    for t in &all {
        // The palette and the colors the interface reads agree.
        // (A gradient theme's panels are see-through, so only their colors are compared.)
        assert_eq!(t.rail[..3], t.palette.bg_dark.to_rgba()[..3]);
        assert_eq!(t.gradient.is_some(), t.rail[3] < 1.0, "{}: the panels are see-through only when there is a gradient to show", t.name);
        assert_eq!(t.accent, t.palette.primary.to_rgba());
        assert_eq!(t.divider, t.palette.border_muted.to_rgba());
    }
}

#[test]
fn a_theme_round_trips_through_json_with_the_published_names() {
    for t in builtin() {
        let json = t.to_json();
        for name in ["bg-dark", "bg", "bg-light", "text", "text-muted", "highlight", "border", "border-muted", "primary", "secondary", "danger", "warning", "success", "info", "selector-dot", "selector-tick"] {
            assert!(json.contains(&format!("\"{name}\"")), "{}: no {name} in its JSON", t.name);
        }
        assert_eq!(Theme::from_json(&json).unwrap(), t);
    }
    assert!(Theme::from_json(r##"{"name":"x","palette":{"bg-dark":"nonsense"}}"##).is_err());
    assert_eq!(Color::from_hex("#1e1f22"), Some(Color::rgb(0x1e1f22)));
    assert_eq!(Color::from_hex("#1e1f2280").map(Color::to_hex), Some("#1e1f2280".to_owned()));
    assert_eq!(Color::from_hex("1e1f22"), None);
    assert_eq!(Color::from_hex("#é1f22"), None);
}

#[test]
fn a_palette_slot_reads_and_writes_the_color_it_names() {
    let mut p = Theme::dark().palette;
    for (i, slot) in PaletteSlot::ALL.into_iter().enumerate() {
        let color = Color::rgb(0x010203 * (i as u32 + 1));
        slot.set(&mut p, color);
        // The accent also moves its on-color and selectors, so only a slot that is not the accent is read back after the rest are set.
        if slot != PaletteSlot::Primary {
            assert_eq!(slot.get(&p), color, "{slot:?}");
        }
    }
    assert_eq!(PaletteSlot::ALL.len(), 26, "the twenty-three colors of the interface and the three metals");
}

#[test]
fn colors_make_a_readable_palette_from_one_to_seven_colors_and_either_base() {
    for light in [false, true] {
        for colors in [vec![], vec![Color::rgb(0xff0000)], vec![Color::WHITE, Color::BLACK], vec![Color::rgb(0x00ff00), Color::rgb(0x0000ff), Color::rgb(0xffff00)], vec![Color::rgb(0x112233); 7]] {
            let t = Theme::custom("x", palette_from_colors(&colors, light), None);
            for bg in [t.rail, t.sidebar, t.surface, t.raised] {
                assert!(contrast(t.text, bg) >= 7.0, "{colors:?} light={light}: text is unreadable");
            }
            assert!(contrast(t.accent_text, t.accent) >= 3.0);
            for bg in [t.rail, t.sidebar, t.surface, t.raised, t.hover] {
                assert!(contrast(t.selector_dot, bg) >= 3.0, "{colors:?} light={light}: the accent blends into a panel");
            }
        }
    }
}

#[test]
fn a_gradient_is_kept_in_range_and_comes_back_from_a_theme_file() {
    let wild = Gradient { colors: vec![Color::rgb(0x112233); 9], angle: -45, strength: 250 };
    let g = wild.clamped().unwrap();
    assert_eq!((g.colors.len(), g.angle, g.strength), (7, 315, 100));
    assert_eq!(Gradient { colors: vec![Color::BLACK], angle: 0, strength: 0 }.clamped().unwrap().colors.len(), 2);
    assert!(Gradient { colors: vec![], angle: 0, strength: 0 }.clamped().is_none());
    // A strength of 0 keeps the panels solid; a file can leave the angle and strength out.
    let solid = Theme::dark().with_gradient(&Gradient { colors: vec![Color::BLACK, Color::WHITE], angle: 90, strength: 0 });
    assert_eq!(solid.surface[3], 1.0);
    let json = r##"{"name":"mine","palette":{},"gradient":{"colors":["#112233","#445566"]}}"##;
    assert!(Theme::from_json(json).is_err(), "a palette still has to be whole");
    let mut t = Theme::from_gradient("x", &[0x112233, 0x445566], 135, false).spec();
    t.name = "mine".into();
    t.gradient = Some(Gradient { colors: vec![Color::rgb(0x112233), Color::rgb(0x445566)], angle: 135, strength: 70 });
    let back = Theme::from_json(&Theme::from_spec(&t).to_json()).unwrap();
    assert_eq!(back.gradient, t.gradient);
    assert!(Theme::dark().to_json().find("gradient").is_none(), "plain themes write no gradient");
    // An accent change keeps the gradient.
    assert!(Theme::from_gradient("x", &[0x112233, 0x445566], 135, false).with_accent("x", [1.0, 0.0, 0.0, 1.0]).gradient.is_some());
}

#[test]
fn markdown_colors_can_be_read_on_every_panel_of_every_theme() {
    for theme in builtin() {
        let m = theme.markdown_colors();
        let p = &theme.palette;
        let opaque = |c: Rgba| Color::from_rgba([c[0], c[1], c[2], 1.0]);
        let code = opaque(m.code_background);
        let header = opaque(m.table_header);
        let zebra = p.bg_light.mix(opaque(m.table_zebra), m.table_zebra[3]);
        let panels = [p.bg_light, p.bg, p.raised, code, header, zebra];
        let colors = [("table header", m.table_header_text), ("text", m.text), ("muted", m.muted), ("link", m.link), ("visited", m.link_visited), ("hover", m.link_hover), ("keyword", m.keyword), ("string", m.string), ("comment", m.comment), ("number", m.number), ("type", m.ty), ("function", m.function), ("punctuation", m.punctuation), ("note", m.note), ("tip", m.tip), ("important", m.important), ("warning", m.warning), ("caution", m.caution)];
        for (name, button) in [("idle", m.button_idle), ("hover", m.button_hover), ("pressed", m.button_pressed)] {
            let seen = contrast(m.text, button);
            assert!(seen >= MARKDOWN_CONTRAST - 0.05, "{}: the copy button's text is {seen:.2}:1 on its {name} fill", theme.name);
        }
        for (name, color) in colors {
            for panel in panels {
                let seen = contrast(color, panel.to_rgba());
                assert!(seen >= MARKDOWN_CONTRAST - 0.05, "{}: {name} is {seen:.2}:1 on {}", theme.name, panel.to_hex());
            }
        }
    }
}

#[test]
fn the_ui_opacity_only_thins_the_panels() {
    let solid = Theme::dark();
    assert_eq!(solid.clone().with_ui_opacity(100), solid);
    let thin = solid.clone().with_ui_opacity(50);
    assert_eq!((thin.rail[3], thin.sidebar[3], thin.surface[3]), (0.5, 0.5, 0.5));
    assert_eq!(thin.raised, solid.raised);
    assert_eq!(solid.with_ui_opacity(0).surface[3], 0.0);
}

#[test]
fn a_custom_accent_picks_a_readable_label_and_dot() {
    for accent in [[1.0, 1.0, 0.0, 1.0], [0.0, 0.0, 0.4, 1.0], [0.9, 0.2, 0.2, 1.0]] {
        let t = Theme::dark().with_accent("mine", accent);
        assert!(contrast(t.accent_text, t.accent) >= 4.5);
        assert!(contrast(t.selector_tick, t.selector_checked) >= 4.5);
    }
}

#[test]
fn switching_the_theme_is_atomic_across_threads() {
    let store = Arc::new(ThemeStore::new(Theme::dark()));
    let (a, b) = (Theme::dark(), Theme::catppuccin_mocha());
    let writer = {
        let (store, a, b) = (store.clone(), a.clone(), b.clone());
        std::thread::spawn(move || {
            for i in 0..2000 {
                store.set(if i % 2 == 0 { b.clone() } else { a.clone() });
            }
        })
    };
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let (store, a, b) = (store.clone(), a.clone(), b.clone());
            std::thread::spawn(move || {
                for _ in 0..2000 {
                    let seen = store.get();
                    // Always one theme whole: its name and its colors belong together.
                    assert!(*seen == a || *seen == b, "a half-switched theme was seen");
                }
            })
        })
        .collect();
    writer.join().unwrap();
    for r in readers {
        r.join().unwrap();
    }
    assert_eq!(store.generation(), 2000);
    let before = store.generation();
    store.update(|t| Theme::from_palette(t.name.clone(), Palette { primary: Color::rgb(0x123456), ..t.palette }));
    assert_eq!((store.get().palette.primary, store.generation()), (Color::rgb(0x123456), before + 1));
    assert!(!store.set_named("No such theme") && store.set_named("Midnight"));
}

#[test]
fn the_metals_are_the_same_in_every_theme_and_an_older_theme_file_without_them_gets_them() {
    use super::palette::{COPPER, GOLD, SILVER};
    for t in builtin() {
        assert_eq!((t.palette.gold, t.palette.silver, t.palette.copper), (GOLD, SILVER, COPPER), "{}", t.name);
        assert_eq!((t.gold, t.silver, t.copper), (GOLD.to_rgba(), SILVER.to_rgba(), COPPER.to_rgba()));
    }
    // A theme made from colors has them too, and a theme file written before they existed reads with them.
    assert_eq!(palette_from_colors(&[Color::rgb(0x336699)], false).gold, GOLD);
    let mut json = serde_json::to_value(Theme::dark().spec()).unwrap();
    for key in ["gold", "silver", "copper"] {
        json["palette"].as_object_mut().unwrap().remove(key);
    }
    let old = Theme::from_json(&json.to_string()).unwrap();
    assert_eq!((old.palette.gold, old.palette.silver, old.palette.copper), (GOLD, SILVER, COPPER));
    // They can be changed one at a time, like every other color.
    let mut p = Theme::dark().palette;
    PaletteSlot::Gold.set(&mut p, Color::rgb(0xffd700));
    assert_eq!(p.gold, Color::rgb(0xffd700));
    assert!(PaletteSlot::ALL.contains(&PaletteSlot::Copper));
}
