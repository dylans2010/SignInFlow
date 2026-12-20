# iOS — `SFSignInController` (UIKit)

`SFSignInController` is a UIKit view controller that runs the full Apple ID sign-in. It is available on iOS 16 and later.

## What it shows

- **Email field** — the Apple ID email (`UIKeyboardType.emailAddress`).
- **Password field** — a secure field.
- **Sign In button** — checks the email and password with Apple.
- **Code section** (shown when Apple asks for a code):
  - An instruction label that says where Apple sent the code.
  - A one-time code field (`UIKeyboardType.numberPad`, `textContentType = .oneTimeCode`).
  - A list of the other trusted phone numbers with **SMS** and **Call** buttons.
  - A **Verify Code** button and a **Resend Code** button.
- **Status label** — shows progress and errors.
- **Result section** (shown after success) — shows the information Apple returns:
  the Apple ID, ADSID, token, token expiry, team ID, teams, IDMS token, session key, context and anisette device.

## Present it

Push it on a `UINavigationController`:

```swift
import UIKit
import SignFlowKit

final class WelcomeViewController: UIViewController {
    @IBAction func signInTapped() {
        let controller = SFSignInController()
        controller.onFinish = { [weak self] result in
            switch result {
            case .success(let session):
                // Read session.token, session.appleID, session.adsid and more.
                print(session.formattedDescription)
            case .failure(let error):
                print(error.localizedDescription)
            }
        }
        navigationController?.pushViewController(controller, animated: true)
    }
}
```

Present it modally in its own navigation stack:

```swift
let controller = SFSignInController()
controller.onFinish = { result in
    // Handle the result.
}
let navigation = UINavigationController(rootViewController: controller)
present(navigation, animated: true)
```

## From SwiftUI with `NavigationLink`

Use `SFSignInControllerRepresentable`:

```swift
import SwiftUI
import SignFlowKit

struct SignInScreen: View {
    var body: some View {
        NavigationStack {
            NavigationLink("Sign in to Apple") {
                SFSignInControllerRepresentable { result in
                    switch result {
                    case .success(let session):
                        print(session.token)
                    case .failure(let error):
                        print(error.localizedDescription)
                    }
                }
            }
        }
    }
}
```

See [swiftui.md](swiftui.md) for more.

## Share one client

Pass a client if you want to keep the anisette identity or cancel from outside:

```swift
let client = SFSignInClient()
let controller = SFSignInController(client: client)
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

- The controller keeps the pending challenge between the password step and the code step. Do not create a second controller in the middle of a flow.
- UIKit code is wrapped in `#if canImport(UIKit)`, so the same package builds for macOS without changes.
- The controller does not cancel the sign-in when it is closed. Call `client.cancel()` if you need that.
- For SwiftUI apps, the representable wrapper is the simplest option.
