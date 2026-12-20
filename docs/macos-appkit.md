# macOS — `SFSignInView` (AppKit)

`SFSignInView` is an AppKit view that runs the full Apple ID sign-in. It is available on macOS 13 and later.

## What it shows

- **Email field** — the Apple ID email (`NSTextField`).
- **Password field** — a secure field (`NSSecureTextField`).
- **Sign In button**.
- **Code section** (shown when Apple asks for a code):
  - An instruction label that says where Apple sent the code.
  - A one-time code field.
  - A list of the other trusted phone numbers with **SMS** and **Call** buttons.
  - A **Verify Code** button and a **Resend Code** button.
- **Status label** — shows progress and errors.
- **Result section** (shown after success) — shows the information Apple returns:
  the Apple ID, ADSID, token, token expiry, team ID, teams, IDMS token, session key, context and anisette device.

## Show it in a window

```swift
import AppKit
import SignFlowKit

@MainActor
func showSignIn() {
    let view = SFSignInView(frame: NSRect(x: 0, y: 0, width: 520, height: 760))
    view.onFinish = { result in
        switch result {
        case .success(let session):
            print(session.formattedDescription)
        case .failure(let error):
            print(error.localizedDescription)
        }
    }

    let window = NSWindow(
        contentRect: view.frame,
        styleMask: [.titled, .closable, .resizable],
        backing: .buffered,
        defer: false
    )
    window.title = "Sign in to Apple"
    window.contentView = view
    window.center()
    window.makeKeyAndOrderFront(nil)
}
```

## Show it in an `NSViewController`

```swift
final class SignInViewController: NSViewController {
    override func loadView() {
        let signIn = SFSignInView()
        signIn.onFinish = { result in
            // Handle the result.
        }
        view = signIn
    }
}
```

## From SwiftUI

Use `SFSignInViewRepresentable`:

```swift
import SwiftUI
import SignFlowKit

struct SignInScreen: View {
    var body: some View {
        SFSignInViewRepresentable { result in
            // Handle the result.
        }
        .frame(minWidth: 480, minHeight: 640)
    }
}
```

## Share one client

```swift
let client = SFSignInClient()
let view = SFSignInView(client: client)
```

To stop a sign-in in progress:

```swift
Task { await client.cancel() }
```

## Callbacks

| Property | Type | When it runs |
| --- | --- | --- |
| `onSession` | `((SFSignInSession) -> Void)?` | On success, before `onFinish`. |
| `onFinish` | `((Result<SFSignInSession, Error>) -> Void)?` | Once, on success or on failure. |

## Notes

- AppKit code is wrapped in `#if canImport(AppKit) && !canImport(UIKit)`, so the package also builds for iOS and Mac Catalyst.
- On iOS, use `SFSignInController` instead. See [ios-uikit.md](ios-uikit.md).
- The default frame is 520 × 760 points. The view resizes with its window.
