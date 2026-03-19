use ratatui::style::{palette::tailwind, Color, Modifier, Style};

pub const BG: Color = tailwind::SLATE.c950;
pub const FG: Color = tailwind::SLATE.c200;
pub const DIM: Color = tailwind::SLATE.c500;
pub const BORDER: Color = tailwind::SLATE.c600;
pub const ACCENT: Color = tailwind::BLUE.c400;
pub const SELF_MSG: Color = tailwind::EMERALD.c400;
pub const DM_COLOR: Color = tailwind::VIOLET.c400;
pub const SYSTEM_MSG: Color = tailwind::AMBER.c400;
pub const ERROR: Color = tailwind::RED.c400;
pub const TIMESTAMP: Color = tailwind::SLATE.c500;

const NICK_PALETTE: &[Color] = &[
    tailwind::RED.c400,
    tailwind::ORANGE.c400,
    tailwind::YELLOW.c400,
    tailwind::LIME.c400,
    tailwind::GREEN.c400,
    tailwind::TEAL.c400,
    tailwind::CYAN.c400,
    tailwind::SKY.c400,
    tailwind::BLUE.c400,
    tailwind::INDIGO.c400,
    tailwind::VIOLET.c400,
    tailwind::PURPLE.c400,
    tailwind::FUCHSIA.c400,
    tailwind::PINK.c400,
    tailwind::ROSE.c400,
];

pub fn nick_color(pub_key: &[u8; 32]) -> Color {
    let hash = pub_key[0] as usize ^ pub_key[1] as usize ^ pub_key[2] as usize;
    NICK_PALETTE[hash % NICK_PALETTE.len()]
}

pub fn border_style() -> Style {
    Style::new().fg(BORDER)
}

pub fn dim() -> Style {
    Style::new().fg(DIM)
}

pub fn accent() -> Style {
    Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)
}
