import Foundation
import CoreLocation
import AppKit
import Observation

/// Manages the Location permission that macOS requires before CoreWLAN reveals
/// BSSIDs and the name of the current network. The Wi-Fi scan works without it,
/// just with less detail, so this is always optional.
@MainActor
@Observable
final class WiFiLocation: NSObject, CLLocationManagerDelegate {
    static let shared = WiFiLocation()

    private let manager = CLLocationManager()
    private(set) var status: CLAuthorizationStatus

    override private init() {
        status = manager.authorizationStatus
        super.init()
        manager.delegate = self
    }

    var authorized: Bool { status == .authorized || status == .authorizedAlways }

    /// The user has answered the system prompt (allowed or denied).
    var decided: Bool { status != .notDetermined }

    func request() {
        if status == .notDetermined {
            manager.requestWhenInUseAuthorization()
        } else if status == .denied || status == .restricted {
            // Already denied: only Settings can change it now.
            if let url = URL(string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocationServices") {
                NSWorkspace.shared.open(url)
            }
        }
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let new = manager.authorizationStatus
        Task { @MainActor in self.status = new }
    }
}
