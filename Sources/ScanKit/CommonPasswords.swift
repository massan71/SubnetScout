import Foundation

/// A small built-in list of the passwords that top every public wordlist. It is
/// not the full breach corpus (that is the opt-in Pwned Passwords check): it is
/// enough to catch the obvious ones instantly and offline.
enum CommonPasswords {
    static let set: Set<String> = [
        "password", "password1", "password123", "passw0rd", "p@ssword", "p@ssw0rd",
        "12345678", "123456789", "1234567890", "123123123", "11111111", "00000000",
        "qwertyui", "qwertyuiop", "qwerty123", "1q2w3e4r", "1qaz2wsx", "zaq12wsx",
        "asdfghjk", "abcd1234", "a1234567", "1234abcd", "letmein1", "welcome1",
        "admin123", "administrator", "changeme", "default", "internet", "wireless",
        "network1", "guestguest", "iloveyou", "sunshine", "princess", "football",
        "baseball", "superman", "trustno1", "whatever", "starwars", "computer",
        "michelle", "jennifer", "corvette", "harley19", "freedom1", "ncc1701d",
        "dragon123", "monkey123", "master12", "shadow12", "pokemon1", "liverpool",
        "juventus1", "napoli10", "ferrari1", "amoremio", "ciaociao", "casa1234",
        "qwertz123", "azerty123", "soccer12", "hockey12", "mustang1", "batman12",
    ]
}
