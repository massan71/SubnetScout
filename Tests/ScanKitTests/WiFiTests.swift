import Foundation
import Testing
@testable import ScanKit

@Suite struct WiFiAuditTests {
    func net(_ ssid: String?, _ sec: WiFiSecurity, ch: Int = 6, band: WiFiBand = .ghz2_4,
             rssi: Int = -50, bssid: String? = nil, vendor: String? = nil) -> WiFiNetwork {
        WiFiNetwork(ssid: ssid, bssid: bssid, vendor: vendor, rssi: rssi, channel: ch, band: band, security: sec)
    }
    func conn(_ ssid: String?, _ sec: WiFiSecurity, ch: Int = 6, band: WiFiBand = .ghz2_4,
              bssid: String? = nil, vendor: String? = nil) -> WiFiConnection {
        WiFiConnection(ssid: ssid, bssid: bssid, vendor: vendor, security: sec, rssi: -50, channel: ch, band: band)
    }
    func survey(_ cur: WiFiConnection?, _ nets: [WiFiNetwork], location: Bool = true) -> WiFiSurvey {
        WiFiSurvey(interface: "en0", current: cur, networks: nets, locationAuthorized: location)
    }

    @Test func openAndWepAreCritical() {
        let f = WiFiAudit.audit(survey(conn("Home", .open), [net("Home", .open)]), previous: nil)
        #expect(f.contains { $0.ruleID == "wifi-open" && $0.severity == .critical })
        let w = WiFiAudit.audit(survey(conn("Home", .wep), [net("Home", .wep)]), previous: nil)
        #expect(w.contains { $0.ruleID == "wifi-wep" && $0.severity == .critical })
    }

    @Test func wpa2SuggestsWpa3Softly() {
        let f = WiFiAudit.audit(survey(conn("Home", .wpa2), [net("Home", .wpa2)]), previous: nil)
        #expect(f.map(\.ruleID) == ["wifi-no-wpa3"])
        #expect(f[0].severity == .low)
        // WPA3 is clean.
        #expect(WiFiAudit.audit(survey(conn("Home", .wpa3), [net("Home", .wpa3)]), previous: nil).isEmpty)
    }

    @Test func evilTwinDetectedByWeakerSecurity() {
        let s = survey(conn("Home", .wpa3, bssid: "AA:BB:CC:00:00:01"),
                       [net("Home", .wpa3, bssid: "AA:BB:CC:00:00:01"),
                        net("Home", .open, ch: 11, bssid: "66:77:88:00:00:02")])
        let f = WiFiAudit.audit(s, previous: nil)
        #expect(f.contains { $0.ruleID == "wifi-evil-twin" && $0.severity == .high })
    }

    @Test func securityDowngradeVsPreviousScan() {
        let before = survey(conn("Home", .wpa3), [net("Home", .wpa3)])
        let now = survey(conn("Home", .wpa2), [net("Home", .wpa2)])
        let f = WiFiAudit.audit(now, previous: before)
        #expect(f.contains { $0.ruleID == "wifi-security-downgraded" && $0.severity == .high })
    }

    @Test func congestedChannelAndRecommendation() {
        var nets = [net("Home", .wpa3, ch: 6)]
        for i in 1...5 { nets.append(net("Neighbor\(i)", .wpa2, ch: 6, rssi: -60, bssid: "AA:00:00:00:00:0\(i)")) }
        let f = WiFiAudit.audit(survey(conn("Home", .wpa3, ch: 6), nets), previous: nil)
        #expect(f.contains { $0.ruleID == "wifi-congested" })
        // 1 and 11 are free, so one of them is recommended over 6.
        let best = WiFiAudit.recommendedChannel(survey(conn("Home", .wpa3, ch: 6), nets), band: .ghz2_4)
        #expect(best == 1 || best == 11)
    }

    @Test func openNetworkNearbyIsFlagged() {
        let s = survey(conn("Home", .wpa3), [net("Home", .wpa3), net("FreeWiFi", .open, bssid: "12:00:00:00:00:01")])
        #expect(WiFiAudit.audit(s, previous: nil).contains { $0.ruleID == "wifi-open-nearby" })
    }

    @Test func localAdminBSSIDisDetected() {
        #expect(WiFiAudit.isLocallyAdministered("AA:BB:CC:00:00:01"))   // A2 has bit 0x02
        #expect(!WiFiAudit.isLocallyAdministered("AC:BB:CC:00:00:01"))
    }
}

@Suite struct PassphraseStrengthTests {
    @Test func commonAndShortAreVeryExposed() {
        #expect(PassphraseStrength.evaluate("1234567").verdict == .veryWeak)
        let p = PassphraseStrength.evaluate("password")
        #expect(p.verdict <= .weak)
        #expect(p.exposure >= 85)
    }

    @Test func longRandomIsStrongAndLowExposure() {
        let r = PassphraseStrength.evaluate("7qF!v2Lp#9zKmX4@wR8t")
        #expect(r.verdict >= .strong)
        #expect(r.exposure <= 20)
        #expect(r.bits > 80)
    }

    @Test func singleWordIsCappedWeak() {
        #expect(PassphraseStrength.evaluate("sunshine").verdict <= .weak)
    }

    @Test func wordPlusYearIsPenalised() {
        let r = PassphraseStrength.evaluate("juventus1897")
        #expect(r.verdict <= .fair)
        #expect(r.reasons.contains { $0.contains("year") || $0.lowercased().contains("number") })
    }

    @Test func leetVariantOfCommonIsCaught() {
        #expect(PassphraseStrength.evaluate("p@ssw0rd").verdict <= .weak)
    }

    @Test func keyboardWalkIsStructural() {
        #expect(PassphraseStrength.evaluate("1qaz2wsx").verdict <= .weak)
        #expect(PassphraseStrength.evaluate("qwertyuiop").verdict <= .weak)
    }

    @Test func allDigitsIsWeak() {
        #expect(PassphraseStrength.evaluate("19840127").verdict <= .weak)
    }

    @Test func fourRandomWordsAreStrong() {
        let r = PassphraseStrength.evaluate("tavolo-nuvola-pepe-77-lampo")
        #expect(r.verdict >= .strong)
    }

    @Test func exposureFallsAsEntropyRises() {
        let weak = PassphraseStrength.evaluate("aaaaaaaa").exposure
        let strong = PassphraseStrength.evaluate("tavolo-nuvola-pepe-77-lampo").exposure
        #expect(strong < weak)
    }
}

@Suite(.serialized) struct PwnedPasswordsTests {
    /// Offline check of the k-anonymity logic against a canned range response:
    /// "password" has SHA-1 5BAA6…, suffix 1E4C9…; the fake range returns it.
    final class FakeRange: URLProtocol, @unchecked Sendable {
        nonisolated(unsafe) static var body = Data()
        nonisolated(unsafe) static var lastURL: URL?
        override class func canInit(with r: URLRequest) -> Bool { true }
        override class func canonicalRequest(for r: URLRequest) -> URLRequest { r }
        override func startLoading() {
            Self.lastURL = request.url
            let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Self.body)
            client?.urlProtocolDidFinishLoading(self)
        }
        override func stopLoading() {}
        static func session() -> URLSession {
            let c = URLSessionConfiguration.ephemeral; c.protocolClasses = [FakeRange.self]
            return URLSession(configuration: c)
        }
    }

    @Test func sendsOnlyHashPrefixAndCountsMatch() async throws {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        FakeRange.body = Data(["1E4C9B93F3F0682250B6CF8331B7EE68FD8:99", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1"].joined(separator: "\r\n").utf8)
        let n = try await PwnedPasswords.timesSeen("password", session: FakeRange.session())
        #expect(n == 99)
        #expect(FakeRange.lastURL?.absoluteString == "https://api.pwnedpasswords.com/range/5BAA6", "only the 5-char prefix is sent")
    }

    @Test func notFoundReturnsZero() async throws {
        FakeRange.body = Data("ABCDEF0000000000000000000000000000000:3".utf8)
        let n = try await PwnedPasswords.timesSeen("a-passphrase-not-in-the-fake-range", session: FakeRange.session())
        #expect(n == 0)
    }
}
