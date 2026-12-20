//! Which way the crowns in the member list face.

/// The way a crown faces. The icon is one upright drawing; this is how far it is turned clockwise when drawn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CrownFacing {
    /// Turned a quarter clockwise: the default.
    #[default]
    Right,
    /// As the file draws it: upright, points up.
    Up,
    Left,
    Down,
}

impl CrownFacing {
    pub const ALL: [CrownFacing; 4] = [Self::Right, Self::Up, Self::Left, Self::Down];

    /// How far the upright drawing is turned clockwise, in degrees.
    pub const fn degrees(self) -> u16 {
        match self {
            Self::Up => 0,
            Self::Right => 90,
            Self::Down => 180,
            Self::Left => 270,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Right => "Facing right",
            Self::Up => "Facing up",
            Self::Left => "Facing left",
            Self::Down => "Facing down",
        }
    }

    /// The name it is kept under.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Right => "right",
            Self::Up => "up",
            Self::Left => "left",
            Self::Down => "down",
        }
    }

    /// From the name it is kept under; anything unknown is the default.
    pub fn from_key(key: &str) -> Self {
        Self::ALL.into_iter().find(|f| f.key() == key).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_facing_is_a_quarter_turn_of_the_one_drawing_and_is_kept_by_name() {
        assert_eq!(CrownFacing::default(), CrownFacing::Right);
        assert_eq!(CrownFacing::ALL.map(CrownFacing::degrees), [90, 0, 270, 180]);
        for f in CrownFacing::ALL {
            assert_eq!(CrownFacing::from_key(f.key()), f);
        }
        assert_eq!(CrownFacing::from_key("sideways"), CrownFacing::Right, "an unknown name is the default");
    }
}
