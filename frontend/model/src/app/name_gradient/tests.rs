use super::*;

fn rgb3(c: Rgba) -> [i32; 3] {
    [(c[0] * 255.0).round() as i32, (c[1] * 255.0).round() as i32, (c[2] * 255.0).round() as i32]
}

#[test]
fn colors_sit_where_they_are_put_and_hold_past_their_ends() {
    let g = NameGradient { colors: vec![0xFF0000, 0x00FF00, 0x0000FF], positions: vec![0, 25, 100], ..Default::default() };
    assert_eq!(rgb3(g.stops_at(0.0)), [255, 0, 0]);
    assert_eq!(rgb3(g.stops_at(0.25)), [0, 255, 0]);
    assert_eq!(rgb3(g.stops_at(0.625)), [0, 128, 128], "halfway between the second and third");
    assert_eq!(rgb3(g.stops_at(1.0)), [0, 0, 255]);
    let even = NameGradient { colors: vec![0xFF0000, 0x0000FF], ..Default::default() };
    assert_eq!(rgb3(even.stops_at(0.5)), [128, 0, 128]);
    assert_eq!(rgb3(even.stops_at(0.25)), [191, 0, 64]);
    // Colors that do not reach the ends are held there: the first up to its place and the last from its place.
    let inner = NameGradient { colors: vec![0xFF0000, 0x0000FF], positions: vec![20, 80], ..Default::default() };
    assert_eq!(rgb3(inner.stops_at(0.0)), [255, 0, 0]);
    assert_eq!(rgb3(inner.stops_at(0.2)), [255, 0, 0]);
    assert_eq!(rgb3(inner.stops_at(0.8)), [0, 0, 255]);
    assert_eq!(rgb3(inner.stops_at(1.0)), [0, 0, 255]);
}

#[test]
fn the_colors_fade_both_ways_and_there_is_no_edge_anywhere() {
    // The colors go out and come back: the middle is the last color, and the two ends of a trip are the first, so one trip joins the next without a jump.
    for g in [
        NameGradient { colors: vec![0xFF0000, 0x00FF00, 0x0000FF], ..Default::default() },
        NameGradient { colors: vec![0xFF0000, 0x0000FF], positions: vec![20, 80], ..Default::default() },
        NameGradient { colors: vec![0x000000, 0xFFFFFF], positions: vec![0, 100], ..Default::default() },
    ] {
        let last = *g.colors.last().unwrap();
        assert_eq!(rgb3(g.at(0.0)), rgb3(g.stops_at(0.0)));
        assert_eq!(rgb3(g.at(0.5)), rgb3(g.stops_at(1.0)));
        assert_eq!(rgb3(g.at(0.5)), [((last >> 16) & 255) as i32, ((last >> 8) & 255) as i32, (last & 255) as i32]);
        assert_eq!(rgb3(g.at(1.0)), rgb3(g.at(0.0)));
        assert_eq!(rgb3(g.at(0.25)), rgb3(g.at(0.75)), "the same on the way back");
        // Moving a tiny step anywhere, including across the end of a trip and through zero, changes the color by a tiny amount only.
        let mut x = -1.3f32;
        while x < 2.3 {
            let (a, b) = (g.at(x), g.at(x + 0.002));
            let jump = (0..3).map(|k| (a[k] - b[k]).abs()).fold(0.0, f32::max);
            assert!(jump < 0.02, "an edge at {x}: {a:?} then {b:?}");
            x += 0.002;
        }
    }
}

#[test]
fn the_angle_sets_how_far_along_a_point_is_and_zero_runs_upward() {
    let g = |angle| NameGradient { colors: vec![1, 2], angle, ..Default::default() };
    // 90 degrees runs left to right: the left edge is 0, the right edge 1, and height does not matter.
    let right = g(90);
    assert!((right.place(0.0, 0.5, 4.0)).abs() < 1e-5 && (right.place(1.0, 0.5, 4.0) - 1.0).abs() < 1e-5 && (right.place(0.5, 0.0, 4.0) - 0.5).abs() < 1e-5);
    // 270 is the other way round; 0 runs from the bottom to the top (so the top is 1) and ignores how far across a point is.
    assert!((g(270).place(0.0, 0.5, 4.0) - 1.0).abs() < 1e-5);
    let up = g(0);
    assert!((up.place(0.3, 1.0, 4.0)).abs() < 1e-5 && (up.place(0.9, 0.0, 4.0) - 1.0).abs() < 1e-5);
    // A diagonal reaches 0 and 1 at the corners.
    let diagonal = g(45);
    assert!(diagonal.place(0.0, 1.0, 1.0).abs() < 1e-5 && (diagonal.place(1.0, 0.0, 1.0) - 1.0).abs() < 1e-5);
}

#[test]
fn colors_move_forward_backward_or_not_at_all_and_at_the_speed_set() {
    let mut g = NameGradient { colors: vec![1, 2], speed: 50, ..Default::default() };
    assert!((g.drift(2.0) - 1.0).abs() < 1e-6);
    g.motion = Motion::Backward;
    assert!((g.drift(2.0) + 1.0).abs() < 1e-6);
    g.motion = Motion::Still;
    assert_eq!(g.drift(100.0), 0.0);
    // A letter's color changes with time unless it is still, and forward and backward are opposite ways round.
    let moving = NameGradient { colors: vec![0xFF0000, 0x0000FF], ..Default::default() };
    assert_ne!(moving.letter(3, 10, 0.0), moving.letter(3, 10, 0.7));
    let back = NameGradient { motion: Motion::Backward, ..moving.clone() };
    assert_eq!(moving.letter(3, 10, 0.4)[0].to_bits(), back.letter(3, 10, -0.4)[0].to_bits());
}

#[test]
fn scale_and_start_lay_the_gradient_out_and_the_travel_direction_sets_how_much_of_the_movement_is_along_it() {
    let g = NameGradient { colors: vec![0xFF0000, 0x0000FF], ..Default::default() };
    // The usual scale and start lay the colors out as they are.
    assert_eq!(g.lay(0.3, 0.0), g.at(0.3));
    // Twice the scale shows half of it; half the scale shows two trips across the name; the start is a share of a trip.
    let wide = NameGradient { scale: 200, ..g.clone() };
    assert_eq!(wide.lay(0.6, 0.0), g.at(0.3));
    let tight = NameGradient { scale: 50, ..g.clone() };
    assert_eq!(tight.lay(0.25, 0.0), g.at(0.5));
    let started = NameGradient { offset: 25, ..g.clone() };
    assert_eq!(started.lay(0.0, 0.0), g.at(0.25));
    // Travel: with the gradient is all of it, across it none, against it backward, and the way it goes is the cosine in between.
    let flow = |degrees| NameGradient { angle: 90, flow: Some(degrees), speed: 50, ..g.clone() };
    assert!((flow(90).trips_per_second() - 0.5).abs() < 1e-6);
    assert!(flow(0).trips_per_second().abs() < 1e-6, "a quarter turn from the gradient moves it not at all");
    assert!((flow(270).trips_per_second() + 0.5).abs() < 1e-6, "facing away runs backward");
    assert!((flow(45).trips_per_second() - 0.5 * 45f32.to_radians().cos()).abs() < 1e-6);
    let back = NameGradient { motion: Motion::Backward, ..flow(90) };
    assert!((back.trips_per_second() + 0.5).abs() < 1e-6, "backward turns it round");
    // What is out of range is brought back.
    let wild = NameGradient { colors: vec![1, 2], scale: 5000, offset: 200, flow: Some(725), ..Default::default() }.clean();
    assert_eq!((wild.scale, wild.offset, wild.flow), (MAX_SCALE, 99, Some(5)));
    assert_eq!(NameGradient { colors: vec![1, 2], scale: 1, ..Default::default() }.clean().scale, MIN_SCALE);
}

#[test]
fn a_gradient_is_kept_to_what_can_be_drawn() {
    let one = NameGradient { colors: vec![5], ..Default::default() }.clean();
    assert!(!one.is_set());
    let many = NameGradient { colors: vec![1; 12], angle: 725, speed: 0, ..Default::default() }.clean();
    assert_eq!((many.colors.len(), many.angle, many.speed), (GRADIENT_MAX_COLORS, 5, MIN_SPEED));
    // Places that are not one for each color, or that go back, are dropped for even ones.
    assert!(NameGradient { colors: vec![1, 2, 3], positions: vec![0, 50], ..Default::default() }.clean().positions.is_empty());
    assert!(NameGradient { colors: vec![1, 2, 3], positions: vec![0, 60, 40], ..Default::default() }.clean().positions.is_empty());
    assert_eq!(NameGradient { colors: vec![1, 2, 3], positions: vec![0, 60, 200], ..Default::default() }.clean().positions, vec![0, 60, 100]);
}
