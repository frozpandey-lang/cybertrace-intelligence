//! TCP flag parsing shared by the local wire detector and the worldwide DShield classifier.
//!
//! Accepts both notations in use in this codebase: wire capture writes words joined by `|`
//! (`"FIN|PSH|URG"`), DShield writes one letter per flag (`"FPU"`). An empty string means no
//! flags were set (a NULL packet).

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpFlagSet {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub urg: bool,
}

impl TcpFlagSet {
    pub fn parse(raw: &str) -> Self {
        let mut f = Self::default();
        for token in raw.split(|c: char| c == '|' || c == ',' || c.is_whitespace()) {
            let token = token.trim().to_ascii_uppercase();
            if token.is_empty() {
                continue;
            }
            if !f.set_word(&token) {
                for c in token.chars() {
                    f.set_letter(c);
                }
            }
        }
        f
    }

    fn set_word(&mut self, w: &str) -> bool {
        match w {
            "SYN" => self.syn = true,
            "ACK" => self.ack = true,
            "FIN" => self.fin = true,
            "RST" => self.rst = true,
            "PSH" => self.psh = true,
            "URG" => self.urg = true,
            "ECE" | "CWR" => {}
            _ => return false,
        }
        true
    }

    fn set_letter(&mut self, c: char) {
        match c {
            'S' => self.syn = true,
            'A' => self.ack = true,
            'F' => self.fin = true,
            'R' => self.rst = true,
            'P' => self.psh = true,
            'U' => self.urg = true,
            _ => {}
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// What a single TCP packet's flag combination looks like from a probing point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpProbeKind {
    Syn,
    SynAck,
    /// FIN without ACK. A legitimate close always carries ACK.
    Fin,
    /// FIN+PSH+URG without ACK (SYN optional).
    Xmas,
    /// No flags at all. Never produced by a conforming TCP stack.
    Null,
    Ack,
    Rst,
    Other,
}

impl TcpProbeKind {
    pub fn classify(raw: &str) -> Self {
        let f = TcpFlagSet::parse(raw);
        if f.is_empty() {
            return Self::Null;
        }
        if f.fin && f.psh && f.urg && !f.ack {
            return Self::Xmas;
        }
        if f.rst && !f.syn && !f.fin {
            return Self::Rst;
        }
        match (f.syn, f.ack, f.fin) {
            (true, false, false) => Self::Syn,
            (true, true, false) => Self::SynAck,
            (false, false, true) if !f.psh && !f.urg => Self::Fin,
            (false, true, false) if !f.psh && !f.urg => Self::Ack,
            _ => Self::Other,
        }
    }

    /// Flag combinations that only port scanners and OS fingerprinting tools send.
    pub fn is_stealth_probe(self) -> bool {
        matches!(self, Self::Fin | Self::Xmas | Self::Null)
    }

    pub fn stealth_label(self) -> &'static str {
        match self {
            Self::Fin => "FIN",
            Self::Xmas => "Xmas (FIN+PSH+URG)",
            Self::Null => "NULL (no flags)",
            _ => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wire_and_dshield_notation_identically() {
        assert_eq!(TcpProbeKind::classify("FIN|PSH|URG"), TcpProbeKind::Xmas);
        assert_eq!(TcpProbeKind::classify("FPU"), TcpProbeKind::Xmas);
        assert_eq!(TcpProbeKind::classify("FSPU"), TcpProbeKind::Xmas);
        assert_eq!(TcpProbeKind::classify(""), TcpProbeKind::Null);
        assert_eq!(TcpProbeKind::classify("FIN"), TcpProbeKind::Fin);
        assert_eq!(TcpProbeKind::classify("F"), TcpProbeKind::Fin);
        assert_eq!(TcpProbeKind::classify("SYN"), TcpProbeKind::Syn);
        assert_eq!(TcpProbeKind::classify("S"), TcpProbeKind::Syn);
        assert_eq!(TcpProbeKind::classify("SYN|ACK"), TcpProbeKind::SynAck);
        assert_eq!(TcpProbeKind::classify("SA"), TcpProbeKind::SynAck);
        assert_eq!(TcpProbeKind::classify("RA"), TcpProbeKind::Rst);
        assert_eq!(TcpProbeKind::classify("A"), TcpProbeKind::Ack);
    }

    #[test]
    fn normal_close_and_data_are_not_stealth() {
        for f in ["ACK|FIN", "ACK|PSH", "ACK", "SYN", "SYN|ACK", "RST", "ACK|RST", "ACK|FIN|PSH"] {
            assert!(!TcpProbeKind::classify(f).is_stealth_probe(), "{f} must not be stealth");
        }
    }
}
