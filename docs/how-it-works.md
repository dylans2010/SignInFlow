# How the sign-in works

SignFlowKit uses the same protocol as Apple's Xcode sign-in. The code follows the Apple ID implementation in the WSF-Team Portal project (`Portal/Backend/AppleID`).

## Overview

1. **Anisette** — Apple's sign-in endpoints need device attestation headers. A remote anisette v3 server makes them. An identity is provisioned once per server and stored in `UserDefaults` under `signflowkit.anisette.identity`. Apple ties a token to the machine the anisette data names, so the identity is kept between sign-ins.
2. **URL bag** — the client asks `https://gsa.apple.com/grandslam/GsService2/lookup` for the current sign-in endpoints.
3. **SRP password proof** — the client starts an SRP-6a exchange with Apple (`o: "init"`), gets a salt, the server public key and an iteration count, then sends the proof (`o: "complete"`). The password never leaves the device.
4. **Account data** — Apple sends encrypted account data (`spd`). The client decrypts it with the SRP session key. It holds the ADSID, the IDMS token, the session key and the context.
5. **Two-factor** — Apple says how it wants the second factor:
   - `trustedDeviceSecondaryAuth` — a code on the trusted Apple devices.
   - `secondaryAuth` — a code by SMS to a trusted phone number.
   - `repair` or no challenge — the account has no two-factor, and sign-in is done.
6. **Code check** — the user types the one-time code (OTC). The client sends it to Apple. Apple then asks for a fresh password proof, and the client runs SRP again.
7. **App token** — the client asks for the `com.apple.gs.xcode.auth` app token. Apple sends it encrypted (`et`). The client decrypts it with the session key and reads the token and its expiry.

## Files

| File | Role |
| --- | --- |
| `SFSignInClient.swift` | Public API: `SFSignInClient`, `SFSignInSession`, `SFTwoFactorChallenge` and the other public models. |
| `AppleIDAuth.swift` | The sign-in flow: SRP steps, two-factor requests, code check, app token. |
| `SRP.swift` | SRP-6a client with a 2048-bit group, SHA-256 and PBKDF2 password stretching (`s2k` and `s2k_fo`). |
| `AnisetteProvider.swift` | Remote anisette v3 client: provisioning over a WebSocket, headers per request, identity storage. |
| `AppleIDSupport.swift` | Errors, anisette headers, client info, plist helpers and the HTTP client. |
| `SFSignInController.swift` | UIKit view controller for iOS. |
| `SFSignInView.swift` | AppKit view for macOS. |
| `SFSignInSwiftUI.swift` | SwiftUI wrappers for both views. |

## Security notes

- The password stays in memory for the current flow only. It is cleared after a successful sign-in and on `cancel()`.
- The session token is a credential. Store it in the Keychain, not in `UserDefaults`.
- The anisette identity is stored in `UserDefaults` as JSON. It is not a password, but it identifies the device to Apple's sign-in servers.
- SignFlowKit uses public anisette servers by default. They are third-party services and can change or stop working. For production apps, host your own anisette v3 server and pass its URL to `SFSignInClient(anisetteServerURL:)`.
- This package is not affiliated with Apple. Use it only with Apple IDs you own and follow Apple's terms.
