# SignFlowKit

SignFlowKit is a Swift package that signs in to Apple with an Apple ID email, password and one-time code (OTC). It follows the same protocol as Apple's Xcode sign-in (GrandSlam + SRP + two-factor) and gives you back the Apple ID session token.

It includes ready-made views for both platforms:

- `SFSignInController` — a UIKit view controller for iOS.
- `SFSignInView` — an AppKit view for macOS.
- `SFSignInControllerRepresentable` / `SFSignInViewRepresentable` — SwiftUI wrappers, so you can use `NavigationLink`.

## Requirements

- iOS 16 or later, or macOS 13 or later.
- Xcode 15 or later (Swift 5.9).
- An internet connection and a remote anisette v3 server (a default one is set).

## Add the package

In Xcode: **File → Add Package Dependencies…**, then enter the repository URL:

```
https://github.com/dylans2010/SignInFlow
```

Or add it in `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/dylans2010/SignInFlow", from: "1.0.0")
],
targets: [
    .target(
        name: "YourApp",
        dependencies: ["SignFlowKit"]
    )
]
```

Then `import SignFlowKit`.

## Quick start

```swift
let client = SFSignInClient()
let result = try await client.signIn(appleID: email, password: password)

switch result {
case .signedIn(let session):
    print(session.token)
case .needsTwoFactor:
    // Ask the user for the code Apple sent, then:
    let session = try await client.submit(code: code)
    print(session.token)
}
```

## Show the sign-in screens

iOS (UIKit):

```swift
let controller = SFSignInController()
controller.onFinish = { result in
    // Handle SFSignInSession or the error.
}
navigationController?.pushViewController(controller, animated: true)
```

iOS (SwiftUI with `NavigationLink`):

```swift
NavigationLink("Sign in to Apple") {
    SFSignInControllerRepresentable { result in
        // Handle SFSignInSession or the error.
    }
}
```

macOS (AppKit):

```swift
let view = SFSignInView()
view.onFinish = { result in
    // Handle SFSignInSession or the error.
}
window.contentView = view
```

## Documentation

See the [docs](docs/README.md) folder:

- [Getting started](docs/getting-started.md)
- [iOS — `SFSignInController`](docs/ios-uikit.md)
- [macOS — `SFSignInView`](docs/macos-appkit.md)
- [SwiftUI and `NavigationLink`](docs/swiftui.md)
- [API reference](docs/api.md)
- [How the sign-in works](docs/how-it-works.md)
