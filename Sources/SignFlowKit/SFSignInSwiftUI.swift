//
//  SFSignInSwiftUI.swift
//  SignFlowKit
//
//  SwiftUI wrappers so the UIKit controller and the AppKit view can be used
//  with NavigationLink or inside any SwiftUI view.
//

#if canImport(SwiftUI)
import SwiftUI

#if canImport(UIKit)
/// A SwiftUI view that shows `SFSignInController` (UIKit, iOS).
///
/// ```swift
/// NavigationLink("Sign in to Apple") {
///     SFSignInControllerRepresentable { result in
///         // Handle the session or the error.
///     }
/// }
/// ```
public struct SFSignInControllerRepresentable: UIViewControllerRepresentable {
	private let client: SFSignInClient
	private let onFinish: ((Result<SFSignInSession, Error>) -> Void)?

	/// Creates the wrapper.
	/// - Parameters:
	///   - client: The sign-in client. A new one is made by default.
	///   - onFinish: Called once when the sign-in succeeds or fails.
	public init(
		client: SFSignInClient = SFSignInClient(),
		onFinish: ((Result<SFSignInSession, Error>) -> Void)? = nil
	) {
		self.client = client
		self.onFinish = onFinish
	}

	public func makeUIViewController(context: Context) -> SFSignInController {
		let controller = SFSignInController(client: client)
		controller.onFinish = onFinish
		return controller
	}

	public func updateUIViewController(_ uiViewController: SFSignInController, context: Context) {}
}
#endif

#if canImport(AppKit) && !canImport(UIKit)
/// A SwiftUI view that shows `SFSignInView` (AppKit, macOS).
///
/// ```swift
/// NavigationLink("Sign in to Apple") {
///     SFSignInViewRepresentable { result in
///         // Handle the session or the error.
///     }
/// }
/// ```
public struct SFSignInViewRepresentable: NSViewRepresentable {
	private let client: SFSignInClient
	private let onFinish: ((Result<SFSignInSession, Error>) -> Void)?

	/// Creates the wrapper.
	/// - Parameters:
	///   - client: The sign-in client. A new one is made by default.
	///   - onFinish: Called once when the sign-in succeeds or fails.
	public init(
		client: SFSignInClient = SFSignInClient(),
		onFinish: ((Result<SFSignInSession, Error>) -> Void)? = nil
	) {
		self.client = client
		self.onFinish = onFinish
	}

	public func makeNSView(context: Context) -> SFSignInView {
		let view = SFSignInView(client: client)
		view.onFinish = onFinish
		return view
	}

	public func updateNSView(_ nsView: SFSignInView, context: Context) {}
}
#endif

#endif
