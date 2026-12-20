//
//  SFSignInView.swift
//  SignFlowKit
//
//  AppKit view for macOS. It has the email and password fields, the one-time
//  code (OTC) section, and the information Apple returns.
//

#if canImport(AppKit) && !canImport(UIKit)
import AppKit

/// An AppKit view that signs in to Apple with an email, a password and a
/// one-time code (OTC).
///
/// Put it in an `NSWindow` or an `NSViewController`, or show it from SwiftUI
/// with `SFSignInViewRepresentable`.
///
/// ```swift
/// let view = SFSignInView(frame: NSRect(x: 0, y: 0, width: 520, height: 760))
/// view.onFinish = { result in
///     switch result {
///     case .success(let session): print(session.token)
///     case .failure(let error): print(error.localizedDescription)
///     }
/// }
/// let window = NSWindow(
///     contentRect: view.frame,
///     styleMask: [.titled, .closable, .resizable],
///     backing: .buffered,
///     defer: false
/// )
/// window.contentView = view
/// window.makeKeyAndOrderFront(nil)
/// ```
@MainActor
public final class SFSignInView: NSView {

	// MARK: Public API

	/// The client that runs the sign-in.
	public let client: SFSignInClient

	/// Called once when the sign-in succeeds or fails.
	public var onFinish: ((Result<SFSignInSession, Error>) -> Void)?

	/// Called when the sign-in succeeds, before `onFinish`.
	public var onSession: ((SFSignInSession) -> Void)?

	/// Creates the view.
	/// - Parameters:
	///   - frame: The starting frame. A useful default size is given.
	///   - client: The sign-in client. A new one is made by default.
	public init(frame: NSRect = NSRect(x: 0, y: 0, width: 520, height: 760), client: SFSignInClient = SFSignInClient()) {
		self.client = client
		super.init(frame: frame)
		buildLayout()
		updateCodeSection()
	}

	@available(*, unavailable)
	required init?(coder: NSCoder) {
		fatalError("Use SFSignInView(frame:client:) instead.")
	}

	// MARK: State

	private var pendingChallenge: SFTwoFactorChallenge?
	private var isBusy = false

	// MARK: Views

	private let contentStack = NSStackView()
	private let titleLabel = NSTextField(labelWithString: "Sign in to Apple")
	private let subtitleLabel = NSTextField(wrappingLabelWithString: "Enter your Apple ID email and password. Apple then sends a one-time code to your trusted devices or phone number.")

	private let emailField = NSTextField()
	private let passwordField = NSSecureTextField()
	private let signInButton = NSButton()

	private let codeSection = NSStackView()
	private let codeInstructionLabel = NSTextField(wrappingLabelWithString: "")
	private let codeField = NSTextField()
	private let numbersStack = NSStackView()
	private let verifyButton = NSButton()
	private let resendButton = NSButton()

	private let statusLabel = NSTextField(wrappingLabelWithString: "")

	private let resultSection = NSStackView()
	private let resultTitleLabel = NSTextField(labelWithString: "Signed In")
	private let resultScrollView = NSScrollView()
	private let resultTextView = NSTextView()

	// MARK: Layout

	private func buildLayout() {
		wantsLayer = true

		contentStack.orientation = .vertical
		contentStack.alignment = .leading
		contentStack.spacing = 12
		contentStack.translatesAutoresizingMaskIntoConstraints = false
		addSubview(contentStack)

		NSLayoutConstraint.activate([
			contentStack.topAnchor.constraint(equalTo: topAnchor, constant: 20),
			contentStack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 20),
			contentStack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -20),
			contentStack.bottomAnchor.constraint(lessThanOrEqualTo: bottomAnchor, constant: -20)
		])

		// Header
		titleLabel.font = .systemFont(ofSize: 24, weight: .bold)
		titleLabel.lineBreakMode = .byWordWrapping
		titleLabel.maximumNumberOfLines = 0
		addToStack(titleLabel)

		subtitleLabel.font = .systemFont(ofSize: 12)
		subtitleLabel.textColor = .secondaryLabelColor
		addToStack(subtitleLabel)

		// Email
		configureField(emailField, placeholder: "Apple ID email")
		addToStack(emailField)

		// Password
		configureField(passwordField, placeholder: "Password")
		addToStack(passwordField)

		// Sign in
		configureButton(signInButton, title: "Sign In")
		signInButton.target = self
		signInButton.action = #selector(signInTapped)
		addToStack(signInButton)

		// Code section
		codeSection.orientation = .vertical
		codeSection.alignment = .leading
		codeSection.spacing = 10
		codeSection.edgeInsets = NSEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
		codeSection.wantsLayer = true
		codeSection.layer?.backgroundColor = NSColor.controlBackgroundColor.cgColor
		codeSection.layer?.cornerRadius = 10
		addToStack(codeSection, fill: true)

		codeInstructionLabel.font = .systemFont(ofSize: 13, weight: .semibold)
		codeInstructionLabel.textColor = .labelColor

		codeField.font = .monospacedDigitSystemFont(ofSize: 20, weight: .medium)
		codeField.alignment = .center
		codeField.placeholderString = "One-time code"
		codeField.bezelStyle = .roundedBezel
		codeField.isEditable = true
		codeField.isSelectable = true
		codeField.focusRingType = .default

		numbersStack.orientation = .vertical
		numbersStack.alignment = .leading
		numbersStack.spacing = 6

		configureButton(verifyButton, title: "Verify Code")
		verifyButton.target = self
		verifyButton.action = #selector(verifyTapped)

		configureButton(resendButton, title: "Resend Code")
		resendButton.target = self
		resendButton.action = #selector(resendTapped)

		for view in [codeInstructionLabel, codeField, numbersStack, verifyButton, resendButton] {
			codeSection.addArrangedSubview(view)
			view.widthAnchor.constraint(equalTo: codeSection.widthAnchor, constant: -24).isActive = true
		}

		// Status
		statusLabel.font = .systemFont(ofSize: 11)
		statusLabel.textColor = .secondaryLabelColor
		addToStack(statusLabel)

		// Result section
		resultSection.orientation = .vertical
		resultSection.alignment = .leading
		resultSection.spacing = 8
		resultSection.edgeInsets = NSEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
		resultSection.wantsLayer = true
		resultSection.layer?.backgroundColor = NSColor.controlBackgroundColor.cgColor
		resultSection.layer?.cornerRadius = 10
		resultSection.isHidden = true
		addToStack(resultSection, fill: true)

		resultTitleLabel.font = .systemFont(ofSize: 13, weight: .semibold)
		resultSection.addArrangedSubview(resultTitleLabel)

		resultTextView.isEditable = false
		resultTextView.isSelectable = true
		resultTextView.drawsBackground = false
		resultTextView.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
		resultTextView.textColor = .labelColor
		resultTextView.isVerticallyResizable = true
		resultTextView.isHorizontallyResizable = false
		resultTextView.autoresizingMask = [.width]
		resultTextView.textContainerInset = NSSize(width: 0, height: 0)
		resultTextView.textContainer?.widthTracksTextView = true

		resultScrollView.hasVerticalScroller = true
		resultScrollView.drawsBackground = false
		resultScrollView.borderType = .noBorder
		resultScrollView.documentView = resultTextView
		resultScrollView.translatesAutoresizingMaskIntoConstraints = false
		resultScrollView.heightAnchor.constraint(greaterThanOrEqualToConstant: 160).isActive = true
		resultScrollView.widthAnchor.constraint(equalTo: resultSection.widthAnchor, constant: -24).isActive = true
		resultSection.addArrangedSubview(resultScrollView)
	}

	private func addToStack(_ view: NSView, fill: Bool = false) {
		contentStack.addArrangedSubview(view)
		view.widthAnchor.constraint(equalTo: contentStack.widthAnchor).isActive = true
	}

	private func configureField(_ field: NSTextField, placeholder: String) {
		field.placeholderString = placeholder
		field.bezelStyle = .roundedBezel
		field.font = .systemFont(ofSize: 13)
		field.isEditable = true
		field.isSelectable = true
		field.focusRingType = .default
		field.lineBreakMode = .byTruncatingTail
		field.usesSingleLineMode = true
		field.heightAnchor.constraint(greaterThanOrEqualToConstant: 24).isActive = true
	}

	private func configureButton(_ button: NSButton, title: String) {
		button.title = title
		button.bezelStyle = .rounded
		button.setButtonType(.momentaryPushIn)
		button.controlSize = .regular
		button.font = .systemFont(ofSize: 13)
		button.heightAnchor.constraint(greaterThanOrEqualToConstant: 28).isActive = true
	}

	private func setButtonTitle(_ button: NSButton, _ title: String) {
		button.title = title
	}

	// MARK: State updates

	private func setBusy(_ busy: Bool) {
		isBusy = busy
		emailField.isEnabled = !busy
		passwordField.isEnabled = !busy
		codeField.isEnabled = !busy
		signInButton.isEnabled = !busy
		verifyButton.isEnabled = !busy
		resendButton.isEnabled = !busy
		signInButton.title = busy && pendingChallenge == nil ? "Signing In…" : "Sign In"
	}

	private func showStatus(_ message: String, isError: Bool = false) {
		statusLabel.stringValue = message
		statusLabel.textColor = isError ? .systemRed : .secondaryLabelColor
	}

	private func updateCodeSection() {
		guard let challenge = pendingChallenge else {
			codeSection.isHidden = true
			numbersStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
			return
		}

		codeSection.isHidden = false
		codeField.stringValue = ""

		switch challenge.method {
		case .device, .choose:
			codeInstructionLabel.stringValue = "Enter the code shown on your trusted Apple devices."
			setButtonTitle(resendButton, "Send Code to Devices Again")
		case .sms:
			let number = challenge.numbers.first(where: { $0.id == challenge.selectedNumberID })?.number
			codeInstructionLabel.stringValue = number.map { "Enter the code Apple sent by SMS to \($0)." }
				?? "Enter the code Apple sent by SMS."
			setButtonTitle(resendButton, "Resend SMS Code")
		case .voice:
			let number = challenge.numbers.first(where: { $0.id == challenge.selectedNumberID })?.number
			codeInstructionLabel.stringValue = number.map { "Enter the code Apple read on the call to \($0)." }
				?? "Enter the code Apple read on the call."
			setButtonTitle(resendButton, "Call Again")
		}

		if let error = challenge.lastError, !error.isEmpty {
			showStatus(error, isError: true)
		}

		numbersStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
		guard challenge.numbers.count > 1 else { return }

		let hint = NSTextField(labelWithString: "Use another trusted number:")
		hint.font = .systemFont(ofSize: 11)
		hint.textColor = .secondaryLabelColor
		numbersStack.addArrangedSubview(hint)

		for number in challenge.numbers {
			let row = NSStackView()
			row.orientation = .horizontal
			row.spacing = 8

			let sms = NSButton(title: "SMS \(number.number)", target: self, action: #selector(smsButtonTapped(_:)))
			sms.bezelStyle = .rounded
			sms.tag = number.id
			sms.font = .systemFont(ofSize: 11)

			let call = NSButton(title: "Call \(number.number)", target: self, action: #selector(callButtonTapped(_:)))
			call.bezelStyle = .rounded
			call.tag = number.id
			call.font = .systemFont(ofSize: 11)

			row.addArrangedSubview(sms)
			row.addArrangedSubview(call)
			numbersStack.addArrangedSubview(row)
		}
	}

	private func showResult(_ session: SFSignInSession) {
		pendingChallenge = nil
		codeSection.isHidden = true
		resultSection.isHidden = false
		resultTextView.string = session.formattedDescription
		showStatus("Sign-in complete.")
		onSession?(session)
		onFinish?(.success(session))
	}

	private func showError(_ error: Error) {
		let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
		showStatus(message, isError: true)
	}

	// MARK: Actions

	@objc private func signInTapped() {
		guard !isBusy else { return }
		window?.makeFirstResponder(nil)

		let email = emailField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
		let password = passwordField.stringValue

		guard !email.isEmpty, !password.isEmpty else {
			showStatus("Enter your Apple ID email and password.", isError: true)
			return
		}

		resultSection.isHidden = true
		showStatus("Signing in…")
		setBusy(true)

		Task { [weak self] in
			guard let self else { return }
			do {
				let result = try await self.client.signIn(appleID: email, password: password)
				self.setBusy(false)
				switch result {
				case .signedIn(let session):
					self.showResult(session)
				case .needsTwoFactor(let challenge):
					self.pendingChallenge = challenge
					self.updateCodeSection()
					self.showStatus("Apple sent a one-time code.")
					self.window?.makeFirstResponder(self.codeField)
				}
			} catch {
				self.setBusy(false)
				self.showError(error)
			}
		}
	}

	@objc private func verifyTapped() {
		guard !isBusy, pendingChallenge != nil else { return }
		window?.makeFirstResponder(nil)

		let code = codeField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
		guard !code.isEmpty else {
			showStatus("Enter the one-time code Apple sent you.", isError: true)
			return
		}

		showStatus("Checking the code…")
		setBusy(true)

		Task { [weak self] in
			guard let self else { return }
			do {
				let session = try await self.client.submit(code: code)
				self.setBusy(false)
				self.showResult(session)
			} catch {
				self.setBusy(false)
				self.showError(error)
			}
		}
	}

	@objc private func resendTapped() {
		guard !isBusy, let challenge = pendingChallenge else { return }
		showStatus("Sending a new code…")
		setBusy(true)

		Task { [weak self] in
			guard let self else { return }
			do {
				let updated: SFTwoFactorChallenge
				switch challenge.method {
				case .device, .choose:
					updated = try await self.client.sendCodeToDevices()
				case .sms, .voice:
					updated = try await self.client.resendCode()
				}
				self.setBusy(false)
				self.pendingChallenge = updated
				self.updateCodeSection()
				self.showStatus("Apple sent a new code.")
			} catch {
				self.setBusy(false)
				self.showError(error)
			}
		}
	}

	@objc private func smsButtonTapped(_ sender: NSButton) {
		sendCodeBySMS(numberID: sender.tag)
	}

	@objc private func callButtonTapped(_ sender: NSButton) {
		callNumber(numberID: sender.tag)
	}

	private func sendCodeBySMS(numberID: Int) {
		guard !isBusy else { return }
		showStatus("Sending the code by SMS…")
		setBusy(true)

		Task { [weak self] in
			guard let self else { return }
			do {
				let updated = try await self.client.sendCodeBySMS(numberID: numberID)
				self.setBusy(false)
				self.pendingChallenge = updated
				self.updateCodeSection()
				self.showStatus("Apple sent the code by SMS.")
			} catch {
				self.setBusy(false)
				self.showError(error)
			}
		}
	}

	private func callNumber(numberID: Int) {
		guard !isBusy else { return }
		showStatus("Calling your trusted number…")
		setBusy(true)

		Task { [weak self] in
			guard let self else { return }
			do {
				let updated = try await self.client.callNumber(numberID: numberID)
				self.setBusy(false)
				self.pendingChallenge = updated
				self.updateCodeSection()
				self.showStatus("Apple is calling your trusted number.")
			} catch {
				self.setBusy(false)
				self.showError(error)
			}
		}
	}
}

#endif
