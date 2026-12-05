import Foundation

// MARK: - Models

/// Security a Wi-Fi network advertises, from weakest to strongest.
public enum WiFiSecurity: String, Codable, Sendable, CaseIterable, Comparable {
    case open, wep, wpa, wpaWPA2, owe, wpa2, wpa2WPA3, wpa3
    case enterpriseWPA, enterpriseWPA2, enterpriseWPA3
    case unknown

    public var label: String {
        switch self {
        case .open: "Open"
        case .wep: "WEP"
        case .wpa: "WPA"
        case .wpaWPA2: "WPA/WPA2"
        case .owe: "Enhanced Open (OWE)"
        case .wpa2: "WPA2"
        case .wpa2WPA3: "WPA2/WPA3"
        case .wpa3: "WPA3"
        case .enterpriseWPA: "WPA Enterprise"
        case .enterpriseWPA2: "WPA2 Enterprise"
        case .enterpriseWPA3: "WPA3 Enterprise"
        case .unknown: "Unknown"
        }
    }

    /// 0 = no protection … 5 = WPA3. Unknown sits in the middle so it never raises alarms on its own.
    public var strength: Int {
        switch self {
        case .open: 0
        case .wep: 1
        case .wpa, .enterpriseWPA: 2
        case .wpaWPA2, .owe, .unknown: 3
        case .wpa2, .enterpriseWPA2: 4
        case .wpa2WPA3, .wpa3, .enterpriseWPA3: 5
        }
    }

    /// Traffic can be read by anyone nearby (no encryption, or WEP that breaks in minutes).
    public var isUnprotected: Bool { self == .open || self == .wep }

    public static func < (a: WiFiSecurity, b: WiFiSecurity) -> Bool { a.strength < b.strength }
}

public enum WiFiBand: String, Codable, Sendable, CaseIterable {
    case ghz2_4 = "2.4 GHz", ghz5 = "5 GHz", ghz6 = "6 GHz", unknown = "?"
}

/// A network (one access point radio) seen in the Wi-Fi scan.
public struct WiFiNetwork: Codable, Hashable, Sendable, Identifiable {
    /// nil = hidden network.
    public var ssid: String?
    /// Access point MAC. macOS only reveals it with the Location permission.
    public var bssid: String?
    public var vendor: String?
    public var rssi: Int
    public var noise: Int?
    public var channel: Int
    public var band: WiFiBand
    /// Channel width in MHz (20, 40, 80, 160, 320).
    public var channelWidth: Int?
    public var security: WiFiSecurity

    public init(ssid: String?, bssid: String? = nil, vendor: String? = nil, rssi: Int, noise: Int? = nil,
                channel: Int, band: WiFiBand, channelWidth: Int? = nil, security: WiFiSecurity) {
        self.ssid = ssid
        self.bssid = bssid
        self.vendor = vendor
        self.rssi = rssi
        self.noise = noise
        self.channel = channel
        self.band = band
        self.channelWidth = channelWidth
        self.security = security
    }

    public var id: String { bssid ?? "\(ssid ?? "<hidden>")|\(band.rawValue)|\(channel)" }
    public var displayName: String { ssid ?? "Hidden network" }

    /// 0…4 bars from the signal strength.
    public var bars: Int {
        switch rssi {
        case (-55)...: 4
        case (-67)...: 3
        case (-75)...: 2
        case (-85)...: 1
        default: 0
        }
    }
}

/// The Wi-Fi network this Mac is connected to.
public struct WiFiConnection: Codable, Hashable, Sendable {
    public var ssid: String?
    public var bssid: String?
    public var vendor: String?
    public var security: WiFiSecurity
    public var rssi: Int
    public var noise: Int?
    public var channel: Int
    public var band: WiFiBand
    public var channelWidth: Int?
    /// e.g. "802.11ax".
    public var phyMode: String?
    /// Mbit/s.
    public var txRate: Double?

    public init(ssid: String?, bssid: String? = nil, vendor: String? = nil, security: WiFiSecurity, rssi: Int,
                noise: Int? = nil, channel: Int, band: WiFiBand, channelWidth: Int? = nil,
                phyMode: String? = nil, txRate: Double? = nil) {
        self.ssid = ssid
        self.bssid = bssid
        self.vendor = vendor
        self.security = security
        self.rssi = rssi
        self.noise = noise
        self.channel = channel
        self.band = band
        self.channelWidth = channelWidth
        self.phyMode = phyMode
        self.txRate = txRate
    }
}

/// Result of a passive Wi-Fi scan: the beacons the networks around broadcast.
/// Nothing is sent to the networks and no connection is attempted.
public struct WiFiSurvey: Codable, Hashable, Sendable {
    public var interface: String?
    public var current: WiFiConnection?
    public var networks: [WiFiNetwork]
    /// The Location permission was granted: SSIDs of the current network and BSSIDs are available.
    public var locationAuthorized: Bool
    public var error: String?
    public var scannedAt: Date

    public init(interface: String?, current: WiFiConnection?, networks: [WiFiNetwork],
                locationAuthorized: Bool, error: String? = nil, scannedAt: Date = Date()) {
        self.interface = interface
        self.current = current
        self.networks = networks
        self.locationAuthorized = locationAuthorized
        self.error = error
        self.scannedAt = scannedAt
    }

    /// Access points that broadcast the name of the current network.
    public var ownNetworks: [WiFiNetwork] {
        guard let ssid = current?.ssid else { return [] }
        return networks.filter { $0.ssid == ssid }
    }

    /// Networks grouped by name (one entry per SSID, strongest radio first).
    public var bySSID: [(ssid: String?, radios: [WiFiNetwork])] {
        Dictionary(grouping: networks, by: \.ssid)
            .map { (ssid: $0.key, radios: $0.value.sorted { $0.rssi > $1.rssi }) }
            .sorted { ($0.radios.first?.rssi ?? -200) > ($1.radios.first?.rssi ?? -200) }
    }
}

public enum WiFiChannel {
    public static func band(channel: Int, hint: WiFiBand = .unknown) -> WiFiBand {
        if hint != .unknown { return hint }
        return channel <= 14 ? .ghz2_4 : .ghz5
    }

    /// 2.4 GHz channels overlap when they are less than 5 apart (20 MHz wide, 5 MHz spacing).
    static func overlaps(_ a: WiFiNetwork, _ b: (channel: Int, band: WiFiBand)) -> Bool {
        guard a.band == b.band else { return false }
        return a.band == .ghz2_4 ? abs(a.channel - b.channel) < 5 : a.channel == b.channel
    }
}

// MARK: - Audit

/// Wi-Fi rules. Findings use `hostKey` as their host, since they concern the
/// wireless network rather than a device with an IP address.
public enum WiFiAudit {
    public static let hostKey = "Wi-Fi"

    /// Nearby networks with a signal above this are counted as competing for the channel.
    static let congestionRSSI = -80
    static let congestedAt = 4

    public static func audit(_ survey: WiFiSurvey, previous: WiFiSurvey?, isLocalAdministered: (String) -> Bool = WiFiAudit.isLocallyAdministered) -> [Finding] {
        var f: [Finding] = []
        func add(_ id: String, _ sev: Severity, _ title: String, _ detail: String, _ fix: String, evidence: String? = nil) {
            f.append(Finding(ruleID: id, severity: sev, title: title, detail: detail, remediation: fix,
                             hostIP: hostKey, evidence: evidence))
        }

        if let cur = survey.current {
            let name = cur.ssid.map { "“\($0)”" } ?? "This Wi-Fi network"
            switch cur.security {
            case .open:
                add("wifi-open", .critical, "Your Wi-Fi network is open",
                    "\(name) has no password and no encryption: anyone in range can join it and read unencrypted traffic.",
                    "Set WPA3 (or WPA2/WPA3) with a long password in the router settings.", evidence: cur.security.label)
            case .wep:
                add("wifi-wep", .critical, "Your Wi-Fi network uses WEP",
                    "\(name) uses WEP, which can be cracked in a few minutes with free tools.",
                    "Switch to WPA3 or WPA2/WPA3 in the router settings and change the password.", evidence: cur.security.label)
            case .wpa, .wpaWPA2, .enterpriseWPA:
                add("wifi-wpa1", .high, "Your Wi-Fi network allows WPA (TKIP)",
                    "\(name) still accepts the original WPA, which uses TKIP: an obsolete and attackable cipher that also slows the network down.",
                    "Select WPA2 (AES) only, or better WPA2/WPA3, in the router settings.", evidence: cur.security.label)
            case .wpa2, .enterpriseWPA2:
                add("wifi-no-wpa3", .low, "Your Wi-Fi network does not use WPA3",
                    "\(name) uses WPA2. It is still safe with a long random password, but its handshake can be captured and the password guessed offline. WPA3 prevents that.",
                    "If all your devices support it, enable WPA3 or the WPA2/WPA3 transition mode on the router.", evidence: cur.security.label)
            case .owe, .wpa2WPA3, .wpa3, .enterpriseWPA3, .unknown:
                break
            }

            // Evil twin: the same name with weaker security than the real network.
            if let ssid = cur.ssid {
                let weaker = survey.networks.filter { $0.ssid == ssid && $0.security != .unknown
                    && cur.security != .unknown && $0.security < cur.security && !sameRadio($0, cur) }
                if !weaker.isEmpty {
                    let list = weaker.map { "\($0.security.label), channel \($0.channel)\($0.bssid.map { ", \($0)" } ?? "")" }
                    add("wifi-evil-twin", .high, "A network imitates yours with weaker security",
                        "Another access point broadcasts “\(ssid)” with weaker security than yours (\(cur.security.label)). It may be a misconfigured extender or a fake access point (evil twin) waiting for devices to join it.",
                        "Check every access point and extender you own. If one is not yours, do not join it, and tell your devices to forget networks that are not WPA2/WPA3.",
                        evidence: list.joined(separator: "; "))
                }

                // Same name, access point from another hardware vendor (needs BSSIDs).
                // Compare the OUI (first three MAC bytes), not the vendor text: the
                // nodes of one mesh share an OUI, so this never flags your own kit.
                if let ownBSSID = cur.bssid, let ownOUI = oui(ownBSSID) {
                    let foreign = survey.ownNetworks.filter { n in
                        guard let b = n.bssid, let o = oui(b) else { return false }
                        return !isLocalAdministered(b) && o != ownOUI && !weaker.contains(n)
                    }
                    if !foreign.isEmpty {
                        let vendors = Set(foreign.compactMap(\.vendor)).sorted().joined(separator: ", ")
                        add("wifi-foreign-ap", .medium, "An access point from another vendor uses your network name",
                            "“\(ssid)” is also broadcast by access points from different hardware (\(vendors.isEmpty ? "unknown vendor" : vendors)) than the one you are connected to (\(cur.vendor ?? "your access point")). If you have no extra access point or extender, it may be a fake copy of your network.",
                            "Check that the listed access points are yours.",
                            evidence: foreign.compactMap { n in n.bssid.map { "\($0) (\(n.vendor ?? "?"))" } }.joined(separator: ", "))
                    }
                }

                // Compared with the previous scan of the same network.
                if let prev = previous, let pc = prev.current, pc.ssid == ssid {
                    if pc.security != .unknown, cur.security != .unknown, cur.security < pc.security {
                        add("wifi-security-downgraded", .high, "Your Wi-Fi security got weaker",
                            "“\(ssid)” used \(pc.security.label) in the previous scan and now uses \(cur.security.label). If you did not change it, someone may have changed the router settings, or you may be connected to a different access point with the same name.",
                            "Check the router's Wi-Fi settings and change the administrator password.",
                            evidence: "\(pc.security.label) → \(cur.security.label)")
                    }
                    if survey.locationAuthorized, prev.locationAuthorized {
                        let before = Set(prev.ownNetworks.compactMap(\.bssid))
                        let added = survey.ownNetworks.filter { n in n.bssid.map { !before.contains($0) } ?? false }
                        if !before.isEmpty, !added.isEmpty {
                            add("wifi-new-ap", .low, "A new access point broadcasts your network name",
                                "\(added.count == 1 ? "An access point that was not there" : "\(added.count) access points that were not there") in the previous scan now broadcast “\(ssid)”. It is normal after adding a mesh node or an extender.",
                                "If you did not add any, find out which device it is.",
                                evidence: added.map { "\($0.bssid ?? "?") \($0.vendor ?? "") ch \($0.channel)" }.joined(separator: ", "))
                        }
                    }
                }
            }

            // Channel congestion on the current channel.
            let competitors = survey.networks.filter { n in
                n.rssi >= congestionRSSI && n.ssid != cur.ssid && WiFiChannel.overlaps(n, (cur.channel, cur.band))
            }
            if competitors.count >= congestedAt {
                let best = recommendedChannel(survey, band: cur.band)
                add("wifi-congested", .info, "Crowded Wi-Fi channel",
                    "\(competitors.count) other networks use or overlap channel \(cur.channel) (\(cur.band.rawValue)). Neighbouring networks compete for airtime and slow each other down.",
                    best.map { "Try channel \($0) in the router settings, or use 5 GHz if your devices support it." }
                        ?? "Prefer the 5 GHz band if your devices support it.",
                    evidence: competitors.map { "\($0.displayName) (ch \($0.channel), \($0.rssi) dBm)" }.joined(separator: ", "))
            }
        }

        // Unprotected networks around: no risk for this network, but devices may join them by themselves.
        let unprotected = survey.bySSID.filter { group in
            group.ssid != nil && group.ssid != survey.current?.ssid && group.radios.contains { $0.security.isUnprotected }
        }
        if !unprotected.isEmpty {
            add("wifi-open-nearby", .info, "Open networks nearby",
                "\(unprotected.count) networks in range have no encryption or use WEP. Devices that joined a network with the same name in the past may connect to them automatically.",
                "Do not join them, and remove open networks you no longer use from your devices' known networks.",
                evidence: unprotected.compactMap(\.ssid).joined(separator: ", "))
        }
        return f
    }

    /// The least crowded channel of the band: 1/6/11 on 2.4 GHz, the free 5 GHz channel with the fewest networks.
    public static func recommendedChannel(_ survey: WiFiSurvey, band: WiFiBand) -> Int? {
        let candidates: [Int] = switch band {
        case .ghz2_4: [1, 6, 11]
        case .ghz5: [36, 40, 44, 48, 149, 153, 157, 161]
        default: []
        }
        guard !candidates.isEmpty else { return nil }
        func load(_ ch: Int) -> Double {
            survey.networks.filter { $0.ssid != survey.current?.ssid && WiFiChannel.overlaps($0, (ch, band)) }
                .map { Double(max(1, $0.rssi + 100)) }.reduce(0, +)
        }
        let best = candidates.min { load($0) < load($1) }
        return best == survey.current?.channel ? nil : best
    }

    /// First three bytes of a MAC ("AA:BB:CC"), the vendor prefix.
    static func oui(_ mac: String) -> String? {
        let parts = mac.split(separator: ":")
        return parts.count >= 3 ? parts.prefix(3).joined(separator: ":").uppercased() : nil
    }

    /// Randomized or virtual BSSIDs (second bit of the first byte): their OUI says nothing about the vendor.
    public static func isLocallyAdministered(_ mac: String) -> Bool {
        guard let first = UInt8(mac.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }

    private static func sameRadio(_ n: WiFiNetwork, _ c: WiFiConnection) -> Bool {
        if let a = n.bssid, let b = c.bssid { return a == b }
        return n.channel == c.channel && n.band == c.band
    }
}
