# Getting started

## 1. Requirements

- iOS 16 or later, or macOS 13 or later.
- Xcode 15 or later (Swift 5.9).
- An internet connection.
- A remote anisette v3 server. The default is `https://anisette.lillq.me`. Pass your own URL to `SFSignInClient(anisetteServerURL:)` if you host one.

## 2. Add the package

### In Xcode

1. Open your app project.
2. Select **File → Add Package Dependencies…**.
3. Enter `https://github.com/dylans2010/SignInFlow`.
4. Select the `SignFlowKit` product and add it to your app target.

### In `Package.swift`

```swift
// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "YourApp",
    platforms: [.iOS(.v16), .macOS(.v13)],
    dependencies: [
        .package(url: "https://github.com/dylans2010/SignInFlow", from: "1.0.0")
    ],
    targets: [
        .target(
            name: "YourApp",
            dependencies: ["SignFlowKit"]
        )
    ]
)
```

## 3. Import the module

```swift
import SignFlowKit
```

## 4. Run a sign-in without UI

```swift
let client = SFSignInClient()

do {
    let result = try await client.signIn(appleID: email, password: password)

    switch result {
    case .signedIn(let session):
        print("Signed in. Token: \(session.token)")
    case .needsTwoFactor(let challenge):
        // Show the code field. Ask Apple to send a new code if needed.
        // challenge.method is .device, .sms, .voice or .choose.
        // challenge.numbers lists the trusted phone numbers.
        let session = try await client.submit(code: userCode)
        print("Signed in. Token: \(session.token)")
    }
} catch {
    print("Sign-in failed: \(error.localizedDescription)")
}
```

## 5. Use a ready-made screen

For iOS, push `SFSignInController`:

```swift
let controller = SFSignInController()
controller.onFinish = { result in
    switch result {
    case .success(let session):
        print(session.token)
    case .failure(let error):
        print(error.localizedDescription)
    }
}
navigationController?.pushViewController(controller, animated: true)
```

For macOS, use `SFSignInView`:

```swift
let view = SFSignInView()
view.onFinish = { result in
    switch result {
    case .success(let session):
        print(session.token)
    case .failure(let error):
        print(error.localizedDescription)
    }
}
```

For SwiftUI, use `SFSignInControllerRepresentable` with a `NavigationLink`:

```swift
NavigationLink("Sign in to Apple") {
    SFSignInControllerRepresentable { result in
        // Handle the result.
    }
}
```

See [ios-uikit.md](ios-uikit.md), [macos-appkit.md](macos-appkit.md) and [swiftui.md](swiftui.md) for details.

## 6. Errors

All errors are `AppleIDError` (`LocalizedError`). Read `error.errorDescription` to show a message to the user.

| Case | Meaning |
| --- | --- |
| `.invalidCredentials` | The email or password is not correct. |
| `.twoFactorRequired` | Apple needs a second factor. |
| `.cancelled` | The sign-in was cancelled. |
| `.network` | A network request failed. |
| `.anisette` | The anisette server failed or refused the request. |
| `.apple` | Apple refused a request. The message comes from Apple. |
| `.notSignedIn` | A step needs a completed sign-in first. |

## Notes

- Check the anisette server URL if `.anisette` errors appear. Public anisette servers can stop working; you can change the URL at runtime with `client.anisetteServerURL = "..."`.
- One `SFSignInClient` keeps the state between `signIn` and `submit(code:)`. Do not make a new client between those two calls.
- Do not store the user's Apple ID password. SignFlowKit keeps it only in memory for the current flow and clears it when sign-in finishes or is cancelled.
