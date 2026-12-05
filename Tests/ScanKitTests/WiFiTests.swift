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
        let r = PassphraseStrength.evaluate("sunshine")
        #expect(r.verdict <= .weak)
    }

    @Test func exposureFallsAsEntropyRises() {
        let weak = PassphraseStrength.evaluate("aaaaaaaa").exposure
        let strong = PassphraseStrength.evaluate("correct-horse-battery-staple-9x").exposure
        #expect(strong < weak)
    }
}
