import Foundation

/// Offline estimate of how hard a Wi-Fi passphrase is to guess. It never tries
/// to crack anything and never leaves the Mac: it only measures the passphrase
/// you type. The point is the same answer a cracker would give ("this password
/// is weak") reached defensively, by reasoning about the passphrase itself —
/// the patterns a real wordlist attack (word+year, dates, keyboard walks,
/// leetspeak, known passwords) tries first.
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
        /// Estimated entropy in bits (after penalties for the patterns found).
        public var bits: Double
        public var verdict: Verdict
        /// Why it is weak, if it is (shown to the user, never the passphrase).
        public var reasons: [String]
        /// Rough offline-guessing time at 100k guesses/s (a modest GPU on a captured handshake).
        public var crackTime: String
        /// How exposed the passphrase is to guessing, 0 (practically unbreakable) … 100 (guessed at once).
        public var exposure: Int
    }

    /// How strongly a pattern shortcuts a guessing attack.
    enum Weakness {
        /// In a wordlist: guessed in the first seconds whatever the length.
        case listed
        /// A human pattern that collapses the search space a lot (single word, keyboard walk…).
        case structural
        /// A smaller dent (a year or date appended to something stronger).
        case mild

        var cap: Verdict {
            switch self {
            case .listed: .veryWeak
            case .structural: .weak
            case .mild: .fair
            }
        }
    }

    public static func evaluate(_ passphrase: String) -> Result {
        let p = passphrase

        // WPA needs 8–63 characters; a short one is rejected or trivially weak.
        if p.count < 8 {
            return Result(bits: 0, verdict: .veryWeak,
                          reasons: ["Shorter than 8 characters: WPA requires at least 8, and anything this short is guessed instantly."],
                          crackTime: "instant", exposure: 100)
        }

        var found: [(reason: String, weakness: Weakness)] = []
        func flag(_ reason: String, _ w: Weakness) { found.append((reason, w)) }

        let lower = p.lowercased()
        let deleet = unleet(lower)

        if CommonPasswords.set.contains(lower) || CommonPasswords.set.contains(deleet) {
            flag("Among the most common passwords (or a letter-for-symbol variant of one): wordlists try it in the first seconds.", .listed)
        }
        if defaultHints.contains(where: { lower.contains($0) }) {
            flag("Looks like a factory default (contains a provider or router brand): these are in public lists.", .listed)
        }
        if allDigits(p) {
            flag("Only digits: the search space is tiny — a date, phone number or PIN is guessed quickly.", p.count <= 10 ? .structural : .mild)
        }
        if isKeyboardWalk(lower) {
            flag("A keyboard pattern (adjacent keys, like “qwertyui” or “1qaz2wsx”): among the first a cracker tries.", .structural)
        }
        if isSequential(p) {
            flag("Mostly a keyboard or number sequence.", .structural)
        }
        if repeatedCharacters(p) {
            flag("Mostly one repeated character.", .structural)
        }
        if isSingleWord(lower) || isSingleWord(deleet) {
            flag("A single dictionary word (plus maybe digits or symbol swaps): exactly what wordlist attacks target.", .structural)
        } else if let tail = wordPlusDigits(lower) {
            flag(tail, .mild)
        }
        if containsYearOrDate(p), !found.contains(where: { $0.reason.hasPrefix("Only digits") }) {
            flag("Contains a year or a date: cracking tools append these to words automatically.", .mild)
        }

        // Entropy, reduced by the patterns found: a year adds few real bits, a
        // structural pattern leaves almost none.
        var bits = entropyBits(p)
        if found.contains(where: { $0.weakness == .structural || $0.weakness == .listed }) {
            bits = min(bits, 28)
        } else if found.contains(where: { $0.weakness == .mild }) {
            bits = max(bits - 12, 18)
        }

        var verdict: Verdict = switch bits {
        case ..<28: .veryWeak
        case ..<40: .weak
        case ..<60: .fair
        case ..<80: .strong
        default: .veryStrong
        }
        if let worst = found.map(\.weakness.cap).min() {
            verdict = min(verdict, worst)
        }
        // A long passphrase of several unrelated words with no pattern is strong.
        if p.count >= 20, found.isEmpty, verdict < .strong { verdict = .strong }

        var reasons = found.map(\.reason)
        if reasons.isEmpty {
            reasons = [verdict >= .strong
                       ? "No obvious weakness. Keep it private and unique to this network."
                       : "No clear pattern, but not long enough to be strong: add more words or length."]
        }

        let shortcut = found.contains { $0.weakness == .listed || $0.weakness == .structural }
        return Result(bits: bits, verdict: verdict, reasons: reasons,
                      crackTime: crackTime(bits: bits, shortcut: shortcut),
                      exposure: exposure(bits: bits, shortcut: shortcut))
    }

    /// Patterns typical of factory default Wi-Fi keys (still guessable if the model is known).
    static let defaultHints = ["telecom", "vodafone", "fastweb", "tiscali", "netgear",
                               "tp-link", "dlink", "linksys", "fritz", "iliadbox", "technicolor"]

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

    /// Replaces the usual symbol-for-letter swaps so "p@ssw0rd" reads as "password".
    /// Maps the symbol-for-letter swaps only (never digit-for-letter), so a year
    /// like "1897" is not turned into letters and mistaken for a word.
    static func unleet(_ s: String) -> String {
        let map: [Character: Character] = ["@": "a", "$": "s", "!": "i", "+": "t"]
        return String(s.map { map[$0] ?? $0 })
    }

    static func allDigits(_ s: String) -> Bool { s.allSatisfy(\.isNumber) }

    /// Letters followed by a short run of digits: "juventus1897", "casa2024".
    static func wordPlusDigits(_ s: String) -> String? {
        let letters = s.prefix { $0.isLetter }
        let rest = s.dropFirst(letters.count)
        guard letters.count >= 4, !rest.isEmpty, rest.allSatisfy(\.isNumber) else { return nil }
        return "A word followed by numbers: this exact shape (word + year/number) is high on every cracking list."
    }

    static func isSingleWord(_ s: String) -> Bool {
        let letters = s.prefix { $0.isLetter }
        return letters.count >= 4 && s.allSatisfy { $0.isLetter || $0.isNumber }
            && letters.count >= s.count - 2
    }

    static func isSequential(_ s: String) -> Bool {
        let seqs = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
        let l = s.lowercased()
        guard l.count >= 4 else { return false }
        for seq in seqs where seq.contains(l) || String(seq.reversed()).contains(l) { return true }
        return false
    }

    /// Runs along adjacent keys on a QWERTY keyboard, including the "1qaz2wsx" diagonals.
    static func isKeyboardWalk(_ s: String) -> Bool {
        let walks = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "qwertz", "azerty",
                     "1qaz", "2wsx", "3edc", "zaq1", "qazwsx", "1q2w3e", "qweasd"]
        guard s.count >= 6 else { return false }
        return walks.contains { w in w.contains(s) || s.contains(w) || String(w.reversed()).contains(s) }
    }

    static func repeatedCharacters(_ s: String) -> Bool {
        Set(s).count <= max(1, s.count / 3)
    }

    static func containsYearOrDate(_ s: String) -> Bool {
        if s.range(of: "(19|20)[0-9]{2}", options: .regularExpression) != nil { return true }
        // ddmmyy / ddmmyyyy / yyyymmdd runs of 6–8 digits.
        return s.range(of: "[0-9]{6,8}", options: .regularExpression) != nil
    }

    /// 0 = practically unbreakable, 100 = guessed immediately. A shortcut keeps it high.
    static func exposure(bits: Double, shortcut: Bool) -> Int {
        if shortcut { return max(85, Int(100 - bits)) }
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
