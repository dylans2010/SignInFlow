# SwiftUI and `NavigationLink`

SignFlowKit gives you two SwiftUI wrappers:

- `SFSignInControllerRepresentable` — wraps `SFSignInController` (UIKit, iOS).
- `SFSignInViewRepresentable` — wraps `SFSignInView` (AppKit, macOS).

Both take an optional `client` and an optional `onFinish` callback.

## Push with `NavigationLink` (iOS)

```swift
import SwiftUI
import SignFlowKit

struct SignInScreen: View {
    @State private var session: SFSignInSession?
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            NavigationLink("Sign in to Apple") {
                SFSignInControllerRepresentable { result in
                    switch result {
                    case .success(let session):
                        self.session = session
                    case .failure(let error):
                        self.errorMessage = error.localizedDescription
                    }
                }
                .navigationTitle("Sign in to Apple")
            }
            .padding()
        }
    }
}
```

## Push with `NavigationLink` (macOS)

```swift
import SwiftUI
import SignFlowKit

struct SignInScreen: View {
    var body: some View {
        NavigationStack {
            NavigationLink("Sign in to Apple") {
                SFSignInViewRepresentable { result in
                    // Handle the result.
                }
            }
        }
    }
}
```

## Use your own client

```swift
@State private var client = SFSignInClient()

var body: some View {
    SFSignInControllerRepresentable(client: client) { result in
        // Handle the result.
    }
}
```

## Show the result yourself

The views already show the returned information in a result section. If you
want to show it in your own screen, use `onFinish`:

```swift
@State private var session: SFSignInSession?

var body: some View {
    Group {
        if let session {
            Text(session.formattedDescription)
                .font(.system(.footnote, design: .monospaced))
        } else {
            SFSignInControllerRepresentable { result in
                if case .success(let session) = result {
                    self.session = session
                }
            }
        }
    }
}
```

## Notes

- The SwiftUI wrappers are wrapped in `#if canImport(SwiftUI)`. On iOS the UIKit wrapper is available; on macOS the AppKit wrapper is available.
- The wrappers do not dismiss themselves. Use the `onFinish` callback to set your own state.
