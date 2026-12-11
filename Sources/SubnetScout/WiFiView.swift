import SwiftUI
import ScanKit

/// "Wi-Fi" tab: the current network, nearby networks and the Wi-Fi audit findings.
struct WiFiView: View {
    @Environment(AppModel.self) private var model
    let result: ScanResult

    var body: some View {
        if let survey = result.wifi {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if !survey.locationAuthorized {
                        locationBanner
                    }
                    if let error = survey.error {
                        Label(error, systemImage: "wifi.exclamationmark")
                            .font(.callout).foregroundStyle(.orange)
                    }
                    if let cur = survey.current {
                        currentCard(cur, survey: survey)
                    }
                    let wifiFindings = result.findings.filter { $0.hostIP == WiFiAudit.hostKey }
                    if !wifiFindings.isEmpty {
                        section("Wi-Fi audit") {
                            ForEach(wifiFindings) { WiFiFindingRow(finding: $0) }
                        }
                    }
                    section("Check your Wi-Fi password") {
                        PassphraseChecker()
                    }
                    section("Networks nearby (\(survey.networks.count))") {
                        if survey.networks.isEmpty {
                            Text("No networks found.").foregroundStyle(.secondary).font(.callout)
                        } else {
                            NetworkList(survey: survey)
                        }
                    }
                }
                .padding(16)
                .frame(maxWidth: 760, alignment: .leading)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            ContentUnavailableView("No Wi-Fi data", systemImage: "wifi.slash",
                description: Text("This scan has no Wi-Fi survey. Turn on the Wi-Fi scan in Settings (⌘,) and run a new scan while connected to Wi-Fi."))
        }
    }

    /// The banner follows the permission as it is now, not as it was when this scan ran:
    /// once Location is allowed, only a new scan can fill in the missing details.
    private var locationBanner: some View {
        let location = WiFiLocation.shared
        return HStack(alignment: .top, spacing: 10) {
            Image(systemName: location.authorized ? "location" : "location.slash").foregroundStyle(.blue)
            VStack(alignment: .leading, spacing: 2) {
                if location.authorized {
                    Text("Location is now allowed").font(.callout.bold())
                    Text("This scan was made before, so it has no access point identifiers (BSSIDs) or current network name. Run a new scan to see them.")
                        .font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("Limited without Location").font(.callout.bold())
                    Text("macOS hides the name of your current network and the access point identifiers (BSSIDs) until you allow Location. Names, security and channels of the other networks are already shown.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if location.authorized {
                Button("Scan Again") { model.startScan() }
                    .disabled(model.isScanning)
            } else if location.decided {
                Button("Open Settings") { location.request() }
            } else {
                Button("Allow Location") { location.request() }
            }
        }
        .padding(10)
        .background(.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }

    private func currentCard(_ cur: WiFiConnection, survey: WiFiSurvey) -> some View {
        section("Connected network") {
            HStack(alignment: .top, spacing: 14) {
                WiFiBars(bars: WiFiNetwork(ssid: cur.ssid, rssi: cur.rssi, channel: cur.channel, band: cur.band, security: cur.security).bars, large: true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(cur.ssid ?? "Current network").font(.title3.bold())
                    HStack(spacing: 8) {
                        SecurityTag(security: cur.security)
                        Text(cur.band.rawValue).badgeStyle()
                        Text("Channel \(cur.channel)").badgeStyle()
                        if let w = cur.channelWidth { Text("\(w) MHz").badgeStyle() }
                    }
                    HStack(spacing: 14) {
                        metric("Signal", "\(cur.rssi) dBm")
                        if let n = cur.noise { metric("Noise", "\(n) dBm") }
                        if let phy = cur.phyMode { metric("Mode", phy) }
                        if let rate = cur.txRate, rate > 0 { metric("Rate", "\(Int(rate)) Mbit/s") }
                    }
                    .padding(.top, 2)
                    if let v = cur.vendor { Text("Access point: \(v)").font(.caption).foregroundStyle(.secondary) }
                    if survey.locationAuthorized, survey.ownNetworks.count > 1 {
                        Text("\(survey.ownNetworks.count) access points broadcast this name (mesh or extenders).")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
            }
        }
    }

    private func metric(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            Text(value).font(.callout.monospacedDigit())
        }
    }

    @ViewBuilder
    private func section<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline)
            content()
        }
    }
}

// MARK: - Network list

private struct NetworkList: View {
    let survey: WiFiSurvey

    var body: some View {
        VStack(spacing: 0) {
            ForEach(Array(survey.bySSID.enumerated()), id: \.offset) { _, group in
                WiFiNetworkRow(group: group, isCurrent: group.ssid != nil && group.ssid == survey.current?.ssid)
                Divider()
            }
        }
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
    }
}

private struct WiFiNetworkRow: View {
    let group: (ssid: String?, radios: [WiFiNetwork])
    let isCurrent: Bool

    var body: some View {
        let strongest = group.radios[0]
        return HStack(spacing: 12) {
            WiFiBars(bars: strongest.bars, large: false)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(group.ssid ?? "Hidden network")
                        .font(.body.weight(isCurrent ? .semibold : .regular))
                        .foregroundStyle(group.ssid == nil ? .secondary : .primary)
                    if isCurrent {
                        Text("connected").font(.caption2.bold()).foregroundStyle(.green)
                    }
                }
                HStack(spacing: 6) {
                    ForEach(bandSummary, id: \.self) { Text($0).font(.caption).foregroundStyle(.secondary) }
                }
            }
            Spacer()
            SecurityTag(security: strongest.security)
            Text("\(strongest.rssi) dBm")
                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                .frame(width: 64, alignment: .trailing)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    /// e.g. ["2.4 GHz ch 6", "5 GHz ch 44"] — one entry per band this name uses.
    private var bandSummary: [String] {
        var seen = Set<WiFiBand>()
        var out: [String] = []
        for r in group.radios where seen.insert(r.band).inserted {
            out.append("\(r.band.rawValue) ch \(r.channel)")
        }
        return out
    }
}

// MARK: - Small components

struct WiFiBars: View {
    let bars: Int
    var large: Bool

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: large ? 30 : 18))
            .foregroundStyle(bars <= 1 ? .orange : .primary)
            .frame(width: large ? 40 : 26)
            .help("\(bars)/4")
    }

    private var symbol: String {
        switch bars {
        case 0: "wifi.slash"
        case 1: "wifi.exclamationmark"
        default: "wifi"
        }
    }
}

struct SecurityTag: View {
    let security: WiFiSecurity

    var body: some View {
        Text(security.label)
            .font(.caption.weight(.medium))
            .padding(.horizontal, 7).padding(.vertical, 2)
            .foregroundStyle(security.isUnprotected ? .white : .primary)
            .background(background, in: Capsule())
    }

    private var background: some ShapeStyle {
        security.isUnprotected ? AnyShapeStyle(.red)
            : security.strength <= 2 ? AnyShapeStyle(.orange.opacity(0.3))
            : AnyShapeStyle(.quaternary)
    }
}

struct WiFiFindingRow: View {
    let finding: Finding

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            SeverityPill(severity: finding.severity, text: finding.severity.label)
                .frame(width: 64, alignment: .leading)
            VStack(alignment: .leading, spacing: 3) {
                Text(finding.title).font(.headline)
                Text(finding.detail).font(.callout)
                Text(finding.remediation).font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 6)
        .padding(.horizontal, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
    }
}

private extension View {
    func badgeStyle() -> some View {
        self.font(.caption).padding(.horizontal, 6).padding(.vertical, 1)
            .background(.quaternary, in: Capsule())
    }
}

// MARK: - Passphrase checker

/// Local, defensive check: estimates how hard the Wi-Fi passphrase is to guess.
/// The passphrase is never stored, never saved to history and never sent anywhere.
struct PassphraseChecker: View {
    @State private var passphrase = ""
    @State private var reveal = false
    @State private var breach = BreachState.idle

    enum BreachState: Equatable { case idle, checking, found(Int), clean, error(String) }

    private var result: PassphraseStrength.Result? {
        passphrase.isEmpty ? nil : PassphraseStrength.evaluate(passphrase)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Type your Wi-Fi password to estimate how hard it is to guess. It stays on this Mac — nothing is saved, and nothing is cracked.")
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                Group {
                    if reveal { TextField("Wi-Fi password", text: $passphrase) }
                    else { SecureField("Wi-Fi password", text: $passphrase) }
                }
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 320)
                .onChange(of: passphrase) { breach = .idle }
                Button(reveal ? "Hide" : "Show") { reveal.toggle() }
                    .controlSize(.small)
                if !passphrase.isEmpty {
                    Button("Clear") { passphrase = ""; reveal = false; breach = .idle }
                        .controlSize(.small)
                }
            }
            if let r = result {
                HStack(spacing: 8) {
                    strengthBar(r.verdict)
                    Text(r.verdict.label).font(.callout.bold()).foregroundStyle(color(r.verdict))
                    Text("· \(r.exposure)% breakable · ~\(Int(r.bits)) bits · offline guess: \(r.crackTime)")
                        .font(.caption).foregroundStyle(.secondary)
                }
                ForEach(r.reasons, id: \.self) { reason in
                    Label(reason, systemImage: r.verdict >= .strong ? "checkmark.circle" : "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(r.verdict >= .strong ? .green : .orange)
                }
                breachRow
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
    }

    @ViewBuilder
    private var breachRow: some View {
        Divider().padding(.vertical, 2)
        switch breach {
        case .idle:
            VStack(alignment: .leading, spacing: 3) {
                Button("Check against leaked-password database") { checkBreach() }
                    .controlSize(.small)
                Text("Queries Have I Been Pwned. Only the first 5 characters of the password's hash are sent — never the password itself.")
                    .font(.caption2).foregroundStyle(.secondary)
            }
        case .checking:
            HStack(spacing: 6) { ProgressView().controlSize(.small); Text("Checking…").font(.caption) }
        case .found(let n):
            Label("Found in known leaks \(n.formatted()) times — do not use it, change your Wi-Fi password.",
                  systemImage: "exclamationmark.octagon.fill")
                .font(.caption).foregroundStyle(.red)
        case .clean:
            Label("Not in the leaked-password database. (This does not prove it is strong — the estimate above still applies.)",
                  systemImage: "checkmark.seal")
                .font(.caption).foregroundStyle(.green)
        case .error(let m):
            Label(m, systemImage: "wifi.exclamationmark").font(.caption).foregroundStyle(.orange)
        }
    }

    private func checkBreach() {
        let pass = passphrase
        breach = .checking
        Task {
            do {
                let n = try await PwnedPasswords.timesSeen(pass)
                breach = n > 0 ? .found(n) : .clean
            } catch {
                breach = .error(error.localizedDescription)
            }
        }
    }

    private func strengthBar(_ v: PassphraseStrength.Verdict) -> some View {
        HStack(spacing: 3) {
            ForEach(0..<5) { i in
                RoundedRectangle(cornerRadius: 2)
                    .fill(i <= v.rawValue ? AnyShapeStyle(color(v)) : AnyShapeStyle(.quaternary))
                    .frame(width: 18, height: 6)
            }
        }
    }

    private func color(_ v: PassphraseStrength.Verdict) -> Color {
        switch v {
        case .veryWeak, .weak: .red
        case .fair: .orange
        case .strong, .veryStrong: .green
        }
    }
}

// MARK: - Sidebar toggle

/// Wi-Fi scan toggle plus the optional Location permission button.
struct WiFiToggle: View {
    @AppStorage(WiFiSettings.enabledKey) private var enabled = true
    @State private var location = WiFiLocation.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Toggle(isOn: $enabled) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Scan nearby Wi-Fi networks")
                    Text("Passive: listens to beacons, joins nothing. Audits your network's security.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            if enabled && !location.authorized {
                Button {
                    location.request()
                } label: {
                    Label(location.decided ? "Allow Location in Settings for AP details"
                                            : "Allow Location for access-point details",
                          systemImage: "location")
                        .font(.caption)
                }
                .controlSize(.small)
                .padding(.leading, 2)
            }
        }
    }
}
