use ratatui::style::{Color, Modifier, Style};
use tls_scanner::Severity;

#[derive(Debug, Clone, Copy, Default)]
pub struct Theme {
    pub colorblind: bool,
}

impl Theme {
    pub const fn new(colorblind: bool) -> Self {
        Self { colorblind }
    }

    pub fn severity_color(self, sev: Severity) -> Color {
        if self.colorblind {
            match sev {
                Severity::Ok => Color::Blue,
                Severity::Info => Color::Cyan,
                Severity::Warn => Color::Magenta,
                Severity::Low => Color::Yellow,
                Severity::Medium => Color::Yellow,
                Severity::High => Color::Yellow,
                Severity::Critical => Color::Magenta,
            }
        } else {
            match sev {
                Severity::Ok => Color::Green,
                Severity::Info => Color::Cyan,
                Severity::Warn => Color::Magenta,
                Severity::Low => Color::Yellow,
                Severity::Medium => Color::Yellow,
                Severity::High => Color::Red,
                Severity::Critical => Color::Red,
            }
        }
    }

    pub fn severity_style(self, sev: Severity) -> Style {
        let base = Style::default().fg(self.severity_color(sev));
        match sev {
            Severity::Medium | Severity::Critical => base.add_modifier(Modifier::BOLD),
            _ => base,
        }
    }

    pub fn severity_badge(self, sev: Severity) -> &'static str {
        match sev {
            Severity::Ok => "[OK] ✓",
            Severity::Info => "[INFO] ·",
            Severity::Warn => "[WARN] ?",
            Severity::Low => "[LOW] !",
            Severity::Medium => "[MED] !",
            Severity::High => "[HIGH] ▲",
            Severity::Critical => "[CRIT] ✖",
        }
    }

    pub fn grade_style(self, grade: &str) -> Style {
        let color = if self.colorblind {
            match grade {
                "A+" | "A" | "A-" => Color::Blue,
                "B" | "C" => Color::Yellow,
                "D" | "E" | "F" | "T" => Color::Magenta,
                _ => Color::Gray,
            }
        } else {
            match grade {
                "A+" | "A" | "A-" => Color::Green,
                "B" | "C" => Color::Yellow,
                "D" | "E" | "F" | "T" => Color::Red,
                _ => Color::Gray,
            }
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }

    pub fn ok_style(self) -> Style {
        self.severity_style(Severity::Ok)
    }

    pub fn warn_style(self) -> Style {
        self.severity_style(Severity::Warn)
    }

    pub fn crit_style(self) -> Style {
        self.severity_style(Severity::Critical)
    }

    pub fn accent(self) -> Style {
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    }

    pub fn muted(self) -> Style {
        Style::default().fg(Color::DarkGray)
    }

    pub fn selected_style(self) -> Style {
        Style::default()
            .bg(Color::DarkGray)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD)
    }

    pub fn border_style(self, focused: bool) -> Style {
        if focused {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::DarkGray)
        }
    }

    pub fn tab_active_style(self) -> Style {
        Style::default()
            .fg(Color::Black)
            .bg(if self.colorblind {
                Color::Blue
            } else {
                Color::Cyan
            })
            .add_modifier(Modifier::BOLD)
    }

    pub fn dir_tx_style(self) -> Style {
        Style::default().fg(Color::Cyan)
    }

    pub fn dir_rx_style(self) -> Style {
        if self.colorblind {
            Style::default().fg(Color::Blue)
        } else {
            Style::default().fg(Color::Green)
        }
    }

    pub fn inconclusive_badge(self) -> &'static str {
        "[INC] ?"
    }

    pub fn heuristic_badge(self) -> &'static str {
        "[HEUR]"
    }
}
