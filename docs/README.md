# SignFlowKit documentation

SignFlowKit signs in to Apple with an Apple ID email, password and one-time code (OTC).

| Page | What it covers |
| --- | --- |
| [Getting started](getting-started.md) | Add the package to your app and run the first sign-in. |
| [iOS — `SFSignInController`](ios-uikit.md) | The UIKit view controller for iOS: fields, code section, result, callbacks. |
| [macOS — `SFSignInView`](macos-appkit.md) | The AppKit view for macOS: fields, code section, result, callbacks. |
| [SwiftUI and `NavigationLink`](swiftui.md) | Use the screens from SwiftUI, including `NavigationLink`. |
| [API reference](api.md) | Every public type, property and method. |
| [How the sign-in works](how-it-works.md) | The Apple ID flow: SRP, anisette, two-factor, app token. |

## Platform support

| Platform | UI class | Framework |
| --- | --- | --- |
| iOS 16+ | `SFSignInController` | UIKit |
| macOS 13+ | `SFSignInView` | AppKit |
| iOS / macOS from SwiftUI | `SFSignInControllerRepresentable`, `SFSignInViewRepresentable` | SwiftUI |

## Sign-in steps

1. Make an `SFSignInClient`.
2. Call `signIn(appleID:password:)`.
3. If the result is `.needsTwoFactor`, show the code field and call `submit(code:)`.
4. If the result is `.signedIn`, read `session.token`.

The views do all four steps for you.
