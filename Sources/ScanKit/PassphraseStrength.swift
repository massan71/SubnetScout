import Foundation

/// Offline estimate of how hard a Wi-Fi passphrase is to guess. It never tries
/// to crack anything and never leaves the Mac: it only measures the passphrase
/// you type. The point is the same answer a cracker would give ("this password
/// is weak") reached defensively, by reasoning about the passphrase itself.
public enum PassphraseStrength {
    public enum Verdict: Int, Sendable, Comparable {
        case veryWeak = 0, weak, fair, strong, veryStrong
        public static func < (a: Verdict, b: Verdict) -> Bool { a.rawValue < b.rawValue }
        public var label: String {
            switch self {
            case .veryWeak: "Very weak"
            case .weak: "Weak"
            case .fair: "Fair"
            case .strong: "Strong"
            case .veryStrong: "Very strong"
            }
        }
    }

    public struct Result: Sendable, Hashable {
        /// Estimated entropy in bits.
        public var bits: Double
        public var verdict: Verdict
        /// Why it is weak, if it is (shown to the user, never the passphrase).
        public var reasons: [String]
        /// Rough offline-guessing time at 100k guesses/s (a modest GPU on a captured handshake).
        public var crackTime: String
        /// How exposed the passphrase is to guessing, 0 (practically unbreakable) … 100 (guessed at once).
        public var exposure: Int
    }

    /// Common passwords and router defaults that a wordlist tries first.
    static let common: Set<String> = [
        "password", "12345678", "123456789", "1234567890", "qwertyuiop", "password1",
        "admin", "administrator", "welcome", "letmein", "changeme", "default", "internet",
        "wireless", "network", "guest", "iloveyou", "sunshine", "princess", "football",
        "monkey", "dragon", "superman", "baseball", "qwerty123", "abcd1234", "a1234567",
    ]

    /// Patterns typical of factory default Wi-Fi keys (still guessable if the model is known).
    static let defaultHints = ["telecom", "vodafone", "fastweb", "tim-", "tiscali", "netgear",
                               "tp-link", "dlink", "linksys", "fritz", "sky", "wind", "iliad"]

    public static func evaluate(_ passphrase: String) -> Result {
        let p = passphrase
        var reasons: [String] = []

        // WPA needs 8–63 characters; a short one is rejected or trivially weak.
        if p.count < 8 {
            return Result(bits: 0, verdict: .veryWeak,
                          reasons: ["Shorter than 8 characters: WPA requires at least 8, and anything this short is guessed instantly."],
                          crackTime: "instant", exposure: 100)
        }

        let lower = p.lowercased()
        if common.contains(lower) {
            reasons.append("Among the most common passwords: a wordlist tries it in the first seconds.")
        }
        if defaultHints.contains(where: { lower.contains($0) }) {
            reasons.append("Looks like a factory default (contains a provider or router brand): these are in public lists.")
        }
        if isSingleWord(lower) {
            reasons.append("A single dictionary word (plus maybe digits): wordlist attacks target exactly this.")
        }
        if isSequential(p) {
            reasons.append("Mostly a keyboard or number sequence.")
        }
        if repeatedCharacters(p) {
            reasons.append("Mostly one repeated character.")
        }

        let bits = entropyBits(p)

        // Start from entropy, then cap the verdict when a wordlist shortcut applies.
        var verdict: Verdict = switch bits {
        case ..<28: .veryWeak
        case ..<40: .weak
        case ..<60: .fair
        case ..<80: .strong
        default: .veryStrong
        }
        if !reasons.isEmpty { verdict = min(verdict, .weak) }
        if p.count >= 20, reasons.isEmpty, verdict < .strong { verdict = .strong } // a long passphrase of words

        if verdict >= .strong && reasons.isEmpty {
            reasons.append("No obvious weakness. Keep it private and unique to this network.")
        }
        let shortcut = !reasonsAreAdvice(reasons)
        return Result(bits: bits, verdict: verdict, reasons: reasons,
                      crackTime: crackTime(bits: bits, shortcut: shortcut),
                      exposure: exposure(bits: bits, shortcut: shortcut))
    }

    // MARK: Heuristics

    static func entropyBits(_ p: String) -> Double {
        var pool = 0
        if p.contains(where: \.isLowercase) { pool += 26 }
        if p.contains(where: \.isUppercase) { pool += 26 }
        if p.contains(where: \.isNumber) { pool += 10 }
        if p.contains(where: { !$0.isLetter && !$0.isNumber }) { pool += 33 }
        pool = max(pool, 1)
        let raw = Double(p.count) * log2(Double(pool))
        // Penalise repetition: distinct characters relative to length.
        let distinct = Double(Set(p).count)
        let variety = min(1, distinct / Double(max(1, p.count)) + 0.3)
        return raw * variety
    }

    static func isSingleWord(_ s: String) -> Bool {
        let letters = s.drop { $0.isLetter }.isEmpty ? s : String(s.prefix { $0.isLetter })
        return letters.count >= 4 && s.allSatisfy { $0.isLetter || $0.isNumber }
            && s.prefix { $0.isLetter }.count >= s.count - 4
    }

    static func isSequential(_ s: String) -> Bool {
        let seqs = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
        let l = s.lowercased()
        guard l.count >= 4 else { return false }
        var run = 0
        for seq in seqs where seq.contains(l) { run = max(run, l.count) }
        return run >= min(l.count, 6)
    }

    static func repeatedCharacters(_ s: String) -> Bool {
        Set(s).count <= max(1, s.count / 3)
    }

    static func reasonsAreAdvice(_ reasons: [String]) -> Bool {
        reasons.count == 1 && reasons[0].hasPrefix("No obvious weakness")
    }

    /// 0 = practically unbreakable, 100 = guessed immediately. A wordlist shortcut
    /// (common password, default, single word) keeps it high regardless of length.
    static func exposure(bits: Double, shortcut: Bool) -> Int {
        if shortcut { return max(85, Int(100 - bits)) }
        // Map entropy to exposure: ~20 bits → ~90%, ~60 bits → ~35%, ~100 bits → ~3%.
        let e = 100.0 / (1 + pow(2, (bits - 55) / 9))
        return min(100, max(1, Int(e.rounded())))
    }

    static func crackTime(bits: Double, shortcut: Bool) -> String {
        if shortcut { return "seconds to minutes (in guess lists)" }
        let guesses = pow(2, bits) / 2
        let seconds = guesses / 100_000      // ~100k WPA guesses/s on a modest GPU
        switch seconds {
        case ..<60: return "under a minute"
        case ..<3_600: return "minutes"
        case ..<86_400: return "hours"
        case ..<2_592_000: return "days"
        case ..<31_536_000: return "months"
        case ..<31_536_000_000: return "years"
        default: return "centuries"
        }
    }
}
