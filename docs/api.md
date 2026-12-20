# API reference

All public types are in the `SignFlowKit` module.

## `SFSignInClient`

An `actor` that runs one Apple ID sign-in. Hold one client for the whole flow.

```swift
public actor SFSignInClient {
    public static let defaultAnisetteServerURL: String
    public init(anisetteServerURL: String = SFSignInClient.defaultAnisetteServerURL)
    public var anisetteServerURL: String { get set }

    public func signIn(appleID: String, password: String) async throws -> SFSignInResult
    public func submit(code: String) async throws -> SFSignInSession
    public func sendCodeToDevices() async throws -> SFTwoFactorChallenge
    public func sendCodeBySMS(numberID: Int) async throws -> SFTwoFactorChallenge
    public func callNumber(numberID: Int) async throws -> SFTwoFactorChallenge
    public func resendCode() async throws -> SFTwoFactorChallenge
    public func cancel()
}
```

| Member | Description |
| --- | --- |
| `defaultAnisetteServerURL` | `https://anisette.lillq.me`. |
| `init(anisetteServerURL:)` | Makes a client. The anisette identity is stored in `UserDefaults`. |
| `anisetteServerURL` | The anisette server in use. Changing it drops the stored identity. |
| `signIn(appleID:password:)` | Starts the sign-in. Returns `.signedIn` or `.needsTwoFactor`. |
| `submit(code:)` | Sends the one-time code for the pending challenge. Returns the session. |
| `sendCodeToDevices()` | Sends a new code to the trusted Apple devices. |
| `sendCodeBySMS(numberID:)` | Sends the code by SMS to a trusted phone number. |
| `callNumber(numberID:)` | Calls a trusted phone number and reads the code. |
| `resendCode()` | Sends the pending code again with the same method. |
| `cancel()` | Stops the sign-in and clears the stored password. |

The email is trimmed and lowercased before it is sent to Apple.

## `SFSignInResult`

```swift
public enum SFSignInResult: Sendable {
    case signedIn(SFSignInSession)
    case needsTwoFactor(SFTwoFactorChallenge)

    public var session: SFSignInSession? { get }
    public var challenge: SFTwoFactorChallenge? { get }
}
```

## `SFSignInSession`

What Apple returns after a full sign-in. `Codable` and `Sendable`.

| Property | Type | Description |
| --- | --- | --- |
| `appleID` | `String` | The Apple ID email, lowercased. |
| `adsid` | `String` | Apple's directory service ID for the account. |
| `token` | `String` | The `com.apple.gs.xcode.auth` app token. |
| `tokenExpiry` | `Date?` | When the token stops working, when Apple said so. |
| `teams` | `[SFTeam]` | The developer teams on the account, when known. |
| `teamID` | `String` | The selected team, when known. |
| `idmsToken` | `String?` | The IDMS token Apple returned at sign-in. |
| `sessionKey` | `Data?` | The session key for Apple's encrypted account data. |
| `context` | `Data?` | The sign-in context Apple returned. |
| `anisetteIdentity` | `AnisetteIdentity?` | The anisette machine the token was issued to. |
| `formattedDescription` | `String` | All fields as readable lines. The views show this. |

## `SFTwoFactorChallenge`

The pending two-factor step.

| Property | Type | Description |
| --- | --- | --- |
| `method` | `SFTwoFactorMethod` | `.device`, `.sms`, `.voice` or `.choose`. |
| `numbers` | `[SFTrustedNumber]` | The trusted phone numbers on the account. |
| `selectedNumberID` | `Int?` | The number Apple sent the code to. |
| `lastError` | `String?` | The last error from Apple, when there is one. |

## `SFTwoFactorMethod`

```swift
public enum SFTwoFactorMethod: String, Hashable, Sendable {
    case device
    case sms
    case voice
    case choose
}
```

## `SFTrustedNumber`

| Property | Type | Description |
| --- | --- | --- |
| `id` | `Int` | The number ID to pass to `sendCodeBySMS(numberID:)` or `callNumber(numberID:)`. |
| `number` | `String` | The number with its dial code. |
| `pushMode` | `String` | Apple's push mode for the number. |

## `SFTeam`

| Property | Type | Description |
| --- | --- | --- |
| `teamID` | `String` | The team ID. |
| `name` | `String` | The team name. |
| `type` | `String?` | The team type, when Apple sends one. |
| `id` | `String` | Same as `teamID`. |

## `AnisetteIdentity`

The provisioned anisette identity. `Codable`, `Hashable`, `Sendable`.

| Property | Type | Description |
| --- | --- | --- |
| `identifier` | `Data` | 16 bytes: the keychain identifier the server provisions with Apple. |
| `adiPB` | `Data` | Apple's provisioning blob. |
| `deviceID` | `String` | The machine UUID. |
| `provisionedAs` | `String` | The client info this identity was provisioned as. |

## `AppleIDError`

```swift
public enum AppleIDError: LocalizedError, Sendable {
    case notSignedIn
    case cancelled
    case invalidCredentials(String?)
    case twoFactorRequired
    case network(String)
    case anisette(String)
    case apple(String)
    case developer(String)
    case certificate(String)
    case keychain(String)
}
```

Read `errorDescription` for a message you can show to the user.

## `SFSignInController` (iOS, UIKit)

```swift
@MainActor
public final class SFSignInController: UIViewController {
    public let client: SFSignInClient
    public var onFinish: ((Result<SFSignInSession, Error>) -> Void)?
    public var onSession: ((SFSignInSession) -> Void)?
    public init(client: SFSignInClient = SFSignInClient())
}
```

## `SFSignInView` (macOS, AppKit)

```swift
@MainActor
public final class SFSignInView: NSView {
    public let client: SFSignInClient
    public var onFinish: ((Result<SFSignInSession, Error>) -> Void)?
    public var onSession: ((SFSignInSession) -> Void)?
    public init(
        frame: NSRect = NSRect(x: 0, y: 0, width: 520, height: 760),
        client: SFSignInClient = SFSignInClient()
    )
}
```

## SwiftUI wrappers

```swift
// iOS
public struct SFSignInControllerRepresentable: UIViewControllerRepresentable {
    public init(
        client: SFSignInClient = SFSignInClient(),
        onFinish: ((Result<SFSignInSession, Error>) -> Void)? = nil
    )
}

// macOS
public struct SFSignInViewRepresentable: NSViewRepresentable {
    public init(
        client: SFSignInClient = SFSignInClient(),
        onFinish: ((Result<SFSignInSession, Error>) -> Void)? = nil
    )
}
```
