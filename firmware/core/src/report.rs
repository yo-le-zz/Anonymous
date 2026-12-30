//! Journal en mémoire pour les rapports de bug. Ne reçoit JAMAIS de contenu,
//! de clé, de jeton, de nom de salon ni d'adresse.

use std::collections::VecDeque;
use std::time::Instant;

const MAX_LINES: usize = 120;

pub struct Journal {
    started: Instant,
    lines: VecDeque<String>,
}

impl Default for Journal {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            lines: VecDeque::new(),
        }
    }
}

impl Journal {
    pub fn log(&mut self, event: &str) {
        let line = format!("[{:>8}s] {event}", self.uptime());
        println!("{line}"); // visible sur le câble série
        if self.lines.len() >= MAX_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    pub fn uptime(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub fn lines(&self) -> impl Iterator<Item = &String> {
        self.lines.iter()
    }
}
