import Foundation

/// Wi-Fi scan setting. On by default: the scan is passive and sends nothing.
enum WiFiSettings {
    static let enabledKey = "wifiScanEnabled"

    static var enabled: Bool {
        UserDefaults.standard.object(forKey: enabledKey) as? Bool ?? true
    }
}
