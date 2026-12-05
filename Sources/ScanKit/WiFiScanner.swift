import Foundation
import CoreWLAN

/// Passive Wi-Fi scan through CoreWLAN: macOS listens for the beacons of the
/// networks in range. No packets are sent to them and no connection is made.
///
/// Without the Location permission macOS hides the BSSIDs and the name of the
/// current network; everything else (names of the other networks, security,
/// channel, signal) is still available.
public enum WiFiScanner {
    /// Scans the networks in range. Blocks for a few seconds: call it off the main thread.
    public static func survey(locationAuthorized: Bool) -> WiFiSurvey? {
        guard let iface = CWWiFiClient.shared().interface(), iface.powerOn() else { return nil }
        let current = connection(iface)
        do {
            // A second attempt: the scan fails with "busy" while the interface is roaming.
            let found = try (try? iface.scanForNetworks(withName: nil)) ?? iface.scanForNetworks(withName: nil)
            let networks = found.map(network).sorted { $0.rssi > $1.rssi }
            return WiFiSurvey(interface: iface.interfaceName, current: current, networks: networks,
                              locationAuthorized: locationAuthorized)
        } catch {
            return WiFiSurvey(interface: iface.interfaceName, current: current, networks: [],
                              locationAuthorized: locationAuthorized, error: error.localizedDescription)
        }
    }

    static func connection(_ iface: CWInterface) -> WiFiConnection? {
        guard let ch = iface.wlanChannel() else { return nil }   // not associated
        return WiFiConnection(ssid: iface.ssid(), bssid: iface.bssid().flatMap(NetworkInfo.normalizeMAC),
                              security: security(iface.security()), rssi: iface.rssiValue(),
                              noise: iface.noiseMeasurement(), channel: ch.channelNumber,
                              band: band(ch.channelBand, channel: ch.channelNumber), channelWidth: width(ch.channelWidth),
                              phyMode: phyMode(iface.activePHYMode()), txRate: iface.transmitRate())
    }

    static func network(_ n: CWNetwork) -> WiFiNetwork {
        let ch = n.wlanChannel
        return WiFiNetwork(ssid: n.ssid.flatMap { $0.isEmpty ? nil : $0 },
                           bssid: n.bssid.flatMap(NetworkInfo.normalizeMAC),
                           rssi: n.rssiValue, noise: n.noiseMeasurement,
                           channel: ch?.channelNumber ?? 0,
                           band: ch.map { band($0.channelBand, channel: $0.channelNumber) } ?? .unknown,
                           channelWidth: ch.flatMap { width($0.channelWidth) },
                           security: security(of: n))
    }

    /// The strongest security the network supports (a transition network supports two).
    static func security(of n: CWNetwork) -> WiFiSecurity {
        let s = n.supportsSecurity
        if s(.wpa3Enterprise) { return .enterpriseWPA3 }
        if s(.wpa2Enterprise) { return .enterpriseWPA2 }
        if s(.wpaEnterprise) || s(.wpaEnterpriseMixed) || s(.enterprise) || s(.dynamicWEP) {
            return s(.wpaEnterpriseMixed) ? .enterpriseWPA2 : .enterpriseWPA
        }
        if s(.wpa3Personal) { return s(.wpa2Personal) ? .wpa2WPA3 : .wpa3 }
        if s(.wpa3Transition) { return .wpa2WPA3 }
        if s(.wpa2Personal) { return s(.wpaPersonal) ? .wpaWPA2 : .wpa2 }
        if s(.wpaPersonalMixed) { return .wpaWPA2 }
        if s(.wpaPersonal) { return .wpa }
        if s(.personal) { return .wpa2 }
        if s(.WEP) { return .wep }
        if s(.OWE) || s(.oweTransition) { return .owe }
        if s(.none) { return .open }
        return .unknown
    }

    static func security(_ s: CWSecurity) -> WiFiSecurity {
        switch s {
        case .none: .open
        case .WEP: .wep
        case .wpaPersonal: .wpa
        case .wpaPersonalMixed: .wpaWPA2
        case .wpa2Personal, .personal: .wpa2
        case .wpa3Transition: .wpa2WPA3
        case .wpa3Personal: .wpa3
        case .dynamicWEP, .wpaEnterprise: .enterpriseWPA
        case .wpaEnterpriseMixed, .wpa2Enterprise, .enterprise: .enterpriseWPA2
        case .wpa3Enterprise: .enterpriseWPA3
        case .OWE, .oweTransition: .owe
        default: .unknown
        }
    }

    static func band(_ b: CWChannelBand, channel: Int) -> WiFiBand {
        switch b {
        case .band2GHz: .ghz2_4
        case .band5GHz: .ghz5
        case .band6GHz: .ghz6
        default: WiFiChannel.band(channel: channel)
        }
    }

    static func width(_ w: CWChannelWidth) -> Int? {
        switch w {
        case .width20MHz: 20
        case .width40MHz: 40
        case .width80MHz: 80
        case .width160MHz: 160
        default: nil
        }
    }

    static func phyMode(_ m: CWPHYMode) -> String? {
        switch m {
        case .mode11a: "802.11a"
        case .mode11b: "802.11b"
        case .mode11g: "802.11g"
        case .mode11n: "802.11n (Wi-Fi 4)"
        case .mode11ac: "802.11ac (Wi-Fi 5)"
        case .mode11ax: "802.11ax (Wi-Fi 6)"
        case .modeNone: nil
        default: "Wi-Fi 7"
        }
    }
}
