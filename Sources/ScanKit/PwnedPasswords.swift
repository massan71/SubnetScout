import Foundation
import CryptoKit

/// Checks a passphrase against the Have I Been Pwned "Pwned Passwords" set
/// (~900M leaked passwords) using k-anonymity: the passphrase is hashed with
/// SHA-1 on this Mac and only the first 5 hex characters of the hash are sent.
/// The service returns every hash suffix that shares those 5 characters, and the
/// match is checked locally. The passphrase itself never leaves the Mac, and no
/// device or account data is sent.
public enum PwnedPasswords {
    public enum CheckError: Error, LocalizedError {
        case network(String)
        public var errorDescription: String? {
            switch self { case .network(let m): "Could not reach the breach database: \(m)" }
        }
    }

    /// Returns how many known breaches contain this passphrase (0 = not found).
    public static func timesSeen(_ passphrase: String, session: URLSession = .shared) async throws -> Int {
        let digest = Insecure.SHA1.hash(data: Data(passphrase.utf8))
        let hex = digest.map { String(format: "%02X", $0) }.joined()
        let prefix = String(hex.prefix(5))
        let suffix = String(hex.dropFirst(5))

        var req = URLRequest(url: URL(string: "https://api.pwnedpasswords.com/range/\(prefix)")!)
        // Padding returns extra fake lines so the response size reveals nothing.
        req.setValue("true", forHTTPHeaderField: "Add-Padding")
        req.setValue("SubnetScout", forHTTPHeaderField: "User-Agent")

        let data: Data, response: URLResponse
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw CheckError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw CheckError.network("unexpected response")
        }
        // Lines are "SUFFIX:COUNT". Split on any newline: the API uses CRLF, which
        // Swift treats as a single Character, so splitting on "\n" alone fails.
        for line in String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let suf = line[..<colon].trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let count = line[line.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
            if suf == suffix, let n = Int(count) { return n }
        }
        return 0
    }
}
