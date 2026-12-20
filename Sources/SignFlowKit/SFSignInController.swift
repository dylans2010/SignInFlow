//
//  SFSignInController.swift
//  SignFlowKit
//
//  UIKit view controller for iOS. It has the email and password fields, the
//  one-time code (OTC) section, and the information Apple returns.
//

#if canImport(UIKit)
import UIKit

/// A UIKit view controller that signs in to Apple with an email, a password
/// and a one-time code (OTC).
///
/// Present it from a `UINavigationController`, or push it with a SwiftUI
/// `NavigationLink` through `SFSignInControllerRepresentable`.
///
/// ```swift
/// let controller = SFSignInController()
/// controller.onFinish = { result in
///     switch result {
///     case .success(let session): print(session.token)
///     case .failure(let error): print(error.localizedDescription)
///     }
/// }
/// navigationController?.pushViewController(controller, animated: true)
/// ```
@MainActor
public final class SFSignInController: UIViewController {

	// MARK: Public API

	/// The client that runs the sign-in. Share one if you need to cancel or
	/// reuse the anisette identity.
	public let client: SFSignInClient

	/// Called once when the sign-in succeeds or fails.
	public var onFinish: ((Result<SFSignInSession, Error>) -> Void)?

	/// Called when the sign-in succeeds, before `onFinish`.
	public var onSession: ((SFSignInSession) -> Void)?

	/// Creates the controller.
	/// - Parameter client: The sign-in client. A new one is made by default.
	public init(client: SFSignInClient = SFSignInClient()) {
		self.client = client
		super.init(nibName: nil, bundle: nil)
	}

	@available(*, unavailable)
	required init?(coder: NSCoder) {
		fatalError("Use SFSignInController(client:) instead.")
	}

	// MARK: State

	private var pendingChallenge: SFTwoFactorChallenge?
	private var isBusy = false

	// MARK: Views

	private let scrollView = UIScrollView()
	private let contentStack = UIStackView()

	private let titleLabel = UILabel()
	private let subtitleLabel = UILabel()

	private let emailField = UITextField()
	private let passwordField = UITextField()
	private let signInButton = UIButton(type: .system)

	private let codeSection = UIStackView()
	private let codeInstructionLabel = UILabel()
	private let codeField = UITextField()
	private let numbersStack = UIStackView()
	private let verifyButton = UIButton(type: .system)
	private let resendButton = UIButton(type: .system)

	private let statusLabel = UILabel()

	private let resultSection = UIStackView()
	private let resultTitleLabel = UILabel()
	private let resultTextView = UITextView()

	// MARK: Lifecycle

	public override func viewDidLoad() {
		super.viewDidLoad()
		view.backgroundColor = .systemBackground
		title = "Sign in to Apple"
		buildLayout()
		updateCodeSection()
	}

	// MARK: Layout

	private func buildLayout() {
		scrollView.translatesAutoresizingMaskIntoConstraints = false
		scrollView.keyboardDismissMode = .interactive
		view.addSubview(scrollView)

		contentStack.axis = .vertical
		contentStack.spacing = 12
		contentStack.translatesAutoresizingMaskIntoConstraints = false
		scrollView.addSubview(contentStack)

		NSLayoutConstraint.activate([
			scrollView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
			scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
			scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
			scrollView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

			contentStack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 20),
			contentStack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -20),
			contentStack.leadingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.leadingAnchor, constant: 20),
			contentStack.trailingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.trailingAnchor, constant: -20)
		])

		// Header
		titleLabel.text = "Sign in to Apple"
		titleLabel.font = .preferredFont(forTextStyle: .title1)
		titleLabel.adjustsFontForContentSizeCategory = true
		titleLabel.numberOfLines = 0

		subtitleLabel.text = "Enter your Apple ID email and password. Apple then sends a one-time code to your trusted devices or phone number."
		subtitleLabel.font = .preferredFont(forTextStyle: .subheadline)
		subtitleLabel.textColor = .secondaryLabel
		subtitleLabel.numberOfLines = 0

		contentStack.addArrangedSubview(titleLabel)
		contentStack.addArrangedSubview(subtitleLabel)

		// Email
		configureField(emailField)
		emailField.placeholder = "Apple ID email"
		emailField.keyboardType = .emailAddress
		emailField.textContentType = .username
		emailField.autocapitalizationType = .none
		emailField.autocorrectionType = .no
		emailField.returnKeyType = .next
		emailField.delegate = self
		contentStack.addArrangedSubview(emailField)

		// Password
		configureField(passwordField)
		passwordField.placeholder = "Password"
		passwordField.isSecureTextEntry = true
		passwordField.textContentType = .password
		passwordField.autocapitalizationType = .none
		passwordField.autocorrectionType = .no
		passwordField.returnKeyType = .go
		passwordField.delegate = self
		contentStack.addArrangedSubview(passwordField)

		// Sign in
		configureButton(signInButton, title: "Sign In")
		signInButton.addTarget(self, action: #selector(signInTapped), for: .touchUpInside)
		contentStack.addArrangedSubview(signInButton)

		// Code section
		codeSection.axis = .vertical
		codeSection.spacing = 10
		codeSection.isLayoutMarginsRelativeArrangement = true
		codeSection.layoutMargins = UIEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
		codeSection.backgroundColor = .secondarySystemBackground
		codeSection.layer.cornerRadius = 12

		codeInstructionLabel.font = .preferredFont(forTextStyle: .headline)
		codeInstructionLabel.numberOfLines = 0
		codeSection.addArrangedSubview(codeInstructionLabel)

		configureField(codeField)
		codeField.placeholder = "One-time code"
		codeField.keyboardType = .numberPad
		codeField.textContentType = .oneTimeCode
		codeField.textAlignment = .center
		codeField.font = .monospacedDigitSystemFont(ofSize: 22, weight: .medium)
		codeSection.addArrangedSubview(codeField)

		numbersStack.axis = .vertical
		numbersStack.spacing = 6
		codeSection.addArrangedSubview(numbersStack)

		configureButton(verifyButton, title: "Verify Code")
		verifyButton.addTarget(self, action: #selector(verifyTapped), for: .touchUpInside)
		codeSection.addArrangedSubview(verifyButton)

		configureButton(resendButton, title: "Resend Code")
		resendButton.addTarget(self, action: #selector(resendTapped), for: .touchUpInside)
		codeSection.addArrangedSubview(resendButton)

		contentStack.addArrangedSubview(codeSection)

		// Status
		statusLabel.font = .preferredFont(forTextStyle: .footnote)
		statusLabel.textColor = .secondaryLabel
		statusLabel.numberOfLines = 0
		contentStack.addArrangedSubview(statusLabel)

		// Result section
		resultSection.axis = .vertical
		resultSection.spacing = 8
		resultSection.isLayoutMarginsRelativeArrangement = true
		resultSection.layoutMargins = UIEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
		resultSection.backgroundColor = .secondarySystemBackground
		resultSection.layer.cornerRadius = 12

		resultTitleLabel.text = "Signed In"
		resultTitleLabel.font = .preferredFont(forTextStyle: .headline)
		resultSection.addArrangedSubview(resultTitleLabel)

		resultTextView.isEditable = false
		resultTextView.isScrollEnabled = false
		resultTextView.backgroundColor = .clear
		resultTextView.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
		resultTextView.textColor = .label
		resultTextView.textContainerInset = .zero
		resultTextView.textContainer.lineFragmentPadding = 0
		resultSection.addArrangedSubview(resultTextView)

		contentStack.addArrangedSubview(resultSection)
	}

	private func configureField(_ field: UITextField) {
		field.borderStyle = .roundedRect
		field.font = .preferredFont(forTextStyle: .body)
		field.adjustsFontForContentSizeCategory = true
		field.autocapitalizationType = .none
		field.autocorrectionType = .no
		field.clearButtonMode = .whileEditing
		field.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
	}

	private func configureButton(_ button: UIButton, title: String) {
		var configuration = UIButton.Configuration.filled()
		configuration.title = title
		configuration.cornerStyle = .medium
		button.configuration = configuration
		button.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
	}

	private func setButtonTitle(_ button: UIButton, _ title: String) {
		button.configuration?.title = title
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
		signInButton.configuration?.showsActivityIndicator = busy && pendingChallenge == nil
		verifyButton.configuration?.showsActivityIndicator = busy && pendingChallenge != nil
	}

	private func showStatus(_ message: String, isError: Bool = false) {
		statusLabel.text = message
		statusLabel.textColor = isError ? .systemRed : .secondaryLabel
	}

	private func updateCodeSection() {
		guard let challenge = pendingChallenge else {
			codeSection.isHidden = true
			numbersStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
			return
		}

		codeSection.isHidden = false
		codeField.text = ""

		switch challenge.method {
		case .device, .choose:
			codeInstructionLabel.text = "Enter the code shown on your trusted Apple devices."
			setButtonTitle(resendButton, "Send Code to Devices Again")
		case .sms:
			let number = challenge.numbers.first(where: { $0.id == challenge.selectedNumberID })?.number
			codeInstructionLabel.text = number.map { "Enter the code Apple sent by SMS to \($0)." }
				?? "Enter the code Apple sent by SMS."
			setButtonTitle(resendButton, "Resend SMS Code")
		case .voice:
			let number = challenge.numbers.first(where: { $0.id == challenge.selectedNumberID })?.number
			codeInstructionLabel.text = number.map { "Enter the code Apple read on the call to \($0)." }
				?? "Enter the code Apple read on the call."
			setButtonTitle(resendButton, "Call Again")
		}

		if let error = challenge.lastError, !error.isEmpty {
			showStatus(error, isError: true)
		}

		numbersStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
		guard challenge.numbers.count > 1 else { return }

		let hint = UILabel()
		hint.text = "Use another trusted number:"
		hint.font = .preferredFont(forTextStyle: .caption1)
		hint.textColor = .secondaryLabel
		numbersStack.addArrangedSubview(hint)

		for number in challenge.numbers {
			let row = UIStackView()
			row.axis = .horizontal
			row.spacing = 8
			row.distribution = .fillEqually

			let sms = UIButton(type: .system)
			sms.setTitle("SMS \(number.number)", for: .normal)
			sms.titleLabel?.font = .preferredFont(forTextStyle: .footnote)
			sms.addAction(UIAction { [weak self] _ in
				self?.sendCodeBySMS(numberID: number.id)
			}, for: .touchUpInside)

			let call = UIButton(type: .system)
			call.setTitle("Call \(number.number)", for: .normal)
			call.titleLabel?.font = .preferredFont(forTextStyle: .footnote)
			call.addAction(UIAction { [weak self] _ in
				self?.callNumber(numberID: number.id)
			}, for: .touchUpInside)

			row.addArrangedSubview(sms)
			row.addArrangedSubview(call)
			numbersStack.addArrangedSubview(row)
		}
	}

	private func showResult(_ session: SFSignInSession) {
		pendingChallenge = nil
		codeSection.isHidden = true
		resultSection.isHidden = false
		resultTextView.text = session.formattedDescription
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
		view.endEditing(true)

		let email = emailField.text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
		let password = passwordField.text ?? ""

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
					self.codeField.becomeFirstResponder()
				}
			} catch {
				self.setBusy(false)
				self.showError(error)
			}
		}
	}

	@objc private func verifyTapped() {
		guard !isBusy, pendingChallenge != nil else { return }
		view.endEditing(true)

		let code = codeField.text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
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

// MARK: - UITextFieldDelegate

extension SFSignInController: UITextFieldDelegate {
	public func textFieldShouldReturn(_ textField: UITextField) -> Bool {
		if textField === emailField {
			passwordField.becomeFirstResponder()
		} else if textField === passwordField {
			passwordField.resignFirstResponder()
			signInTapped()
		}
		return true
	}
}

#endif
