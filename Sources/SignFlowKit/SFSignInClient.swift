//
//  SFSignInClient.swift
//  SignFlowKit
//
//  Public API for Apple ID sign-in with a password and a one-time code (OTC).
//

import Foundation

// MARK: - Public models

/// One developer team that the Apple ID belongs to.
public struct SFTeam: Codable, Hashable, Identifiable, Sendable {
	public var teamID: String
	public var name: String
	public var type: String?

	public var id: String { teamID }

	public init(teamID: String, name: String, type: String? = nil) {
		self.teamID = teamID
		self.name = name
		self.type = type
	}
}

/// What Apple returns after a full sign-in (password + verification code).
public struct SFSignInSession: Codable, Sendable {
	/// The Apple ID email, lowercased.
	public var appleID: String
	/// Apple's directory service ID (adsid) for this account.
	public var adsid: String
	/// The `com.apple.gs.xcode.auth` app token, sent as `X-Apple-GS-Token`.
	public var token: String
	/// When `token` stops working, when Apple said so.
	public var tokenExpiry: Date?
	/// The developer teams on the account, when known.
	public var teams: [SFTeam]
	/// The selected team, when known.
	public var teamID: String
	/// The IDMS token Apple returned at sign-in.
	public var idmsToken: String?
	/// The session key for Apple's encrypted account data.
	public var sessionKey: Data?
	/// The sign-in context Apple returned.
	public var context: Data?
	/// The anisette machine the token was issued to.
	public var anisetteIdentity: AnisetteIdentity?

	public init(
		appleID: String,
		adsid: String,
		token: String,
		tokenExpiry: Date? = nil,
		teams: [SFTeam] = [],
		teamID: String = "",
		idmsToken: String? = nil,
		sessionKey: Data? = nil,
		context: Data? = nil,
		anisetteIdentity: AnisetteIdentity? = nil
	) {
		self.appleID = appleID
		self.adsid = adsid
		self.token = token
		self.tokenExpiry = tokenExpiry
		self.teams = teams
		self.teamID = teamID
		self.idmsToken = idmsToken
		self.sessionKey = sessionKey
		self.context = context
		self.anisetteIdentity = anisetteIdentity
	}

	/// The fields of the session as readable lines. The sign-in views show this.
	public var formattedDescription: String {
		var lines: [String] = []
		lines.append("Apple ID: \(appleID)")
		lines.append("ADSID: \(adsid)")
		lines.append("Token: \(token)")
		if let tokenExpiry {
			lines.append("Token expiry: \(ISO8601DateFormatter().string(from: tokenExpiry))")
		} else {
			lines.append("Token expiry: unknown")
		}
		if !teamID.isEmpty {
			lines.append("Team ID: \(teamID)")
		}
		if !teams.isEmpty {
			let names = teams.map { $0.name.isEmpty ? $0.teamID : "\($0.name) (\($0.teamID))" }
			lines.append("Teams: \(names.joined(separator: ", "))")
		}
		if let idmsToken {
			lines.append("IDMS token: \(idmsToken)")
		}
		if let sessionKey {
			lines.append("Session key: \(sessionKey.base64EncodedString())")
		}
		if let context {
			lines.append("Context: \(context.base64EncodedString())")
		}
		if let anisetteIdentity {
			lines.append("Anisette device: \(anisetteIdentity.deviceID)")
		}
		return lines.joined(separator: "\n")
	}
}

/// A phone number Apple can send a verification code to.
public struct SFTrustedNumber: Hashable, Identifiable, Sendable {
	public var id: Int
	public var number: String
	public var pushMode: String

	public init(id: Int, number: String, pushMode: String) {
		self.id = id
		self.number = number
		self.pushMode = pushMode
	}
}

/// How Apple sends the second factor.
public enum SFTwoFactorMethod: String, Hashable, Sendable {
	/// A code shown on the trusted Apple devices.
	case device
	/// A text message (SMS) to a trusted number.
	case sms
	/// A phone call that reads the code.
	case voice
	/// The last method failed and nothing is pending: let the user pick.
	case choose
}

/// The pending two-factor step. Show the code field and submit the code here.
public struct SFTwoFactorChallenge: Sendable {
	public var method: SFTwoFactorMethod
	public var numbers: [SFTrustedNumber]
	public var selectedNumberID: Int?
	public var lastError: String?

	public init(
		method: SFTwoFactorMethod,
		numbers: [SFTrustedNumber] = [],
		selectedNumberID: Int? = nil,
		lastError: String? = nil
	) {
		self.method = method
		self.numbers = numbers
		self.selectedNumberID = selectedNumberID
		self.lastError = lastError
	}
}

/// The answer to the first step of sign-in.
public enum SFSignInResult: Sendable {
	/// The account has no two-factor challenge, or it passed. The session is ready.
	case signedIn(SFSignInSession)
	/// Apple sent a verification code. Call `submit(code:)` next.
	case needsTwoFactor(SFTwoFactorChallenge)

	/// The session when the sign-in is already complete.
	public var session: SFSignInSession? {
		if case .signedIn(let session) = self { return session }
		return nil
	}

	/// The pending challenge when Apple needs a code.
	public var challenge: SFTwoFactorChallenge? {
		if case .needsTwoFactor(let challenge) = self { return challenge }
		return nil
	}
}

// MARK: - Client

/// Runs an Apple ID sign-in: email + password first, then the one-time code
/// (OTC) that Apple sends to the trusted devices or phone number.
///
/// Hold one client for the whole flow. It keeps the password proof and the
/// pending challenge between steps.
///
/// ```swift
/// let client = SFSignInClient()
/// let result = try await client.signIn(appleID: email, password: password)
/// switch result {
/// case .signedIn(let session):
///     print(session.token)
/// case .needsTwoFactor:
///     let session = try await client.submit(code: code)
///     print(session.token)
/// }
/// ```
public actor SFSignInClient {
	/// The default remote anisette v3 server.
	public static let defaultAnisetteServerURL = "https://anisette.lillq.me"

	private let anisette: AnisetteProvider
	private let auth: AppleIDAuth

	/// - Parameter anisetteServerURL: A remote anisette v3 server. Leave it at
	///   the default unless you host your own.
	public init(anisetteServerURL: String = SFSignInClient.defaultAnisetteServerURL) {
		let provider = AnisetteProvider(serverURL: anisetteServerURL)
		self.anisette = provider
		self.auth = AppleIDAuth(anisette: provider)
	}

	/// The anisette server in use. Changing it drops the stored identity.
	public var anisetteServerURL: String {
		get { anisette.serverURL }
		set { anisette.serverURL = newValue }
	}

	/// Signs in with the Apple ID email and password.
	///
	/// - Returns: `.signedIn` when the account has no two-factor challenge.
	///   `.needsTwoFactor` when Apple sent a code; call `submit(code:)` with
	///   the code the user typed.
	/// - Throws: `AppleIDError` with a readable message.
	public func signIn(appleID: String, password: String) async throws -> SFSignInResult {
		let result = try await auth.signIn(appleID: appleID, password: password)
		return Self.map(result)
	}

	/// Submits the one-time code for the pending challenge and finishes sign-in.
	public func submit(code: String) async throws -> SFSignInSession {
		Self.map(try await auth.submit(code: code))
	}

	/// Sends a new code to the trusted Apple devices.
	public func sendCodeToDevices() async throws -> SFTwoFactorChallenge {
		Self.map(try await auth.sendCodeToDevices())
	}

	/// Sends the code by SMS to a trusted phone number.
	public func sendCodeBySMS(numberID: Int) async throws -> SFTwoFactorChallenge {
		Self.map(try await auth.sendCodeBySMS(numberID: numberID))
	}

	/// Calls a trusted phone number and reads the code.
	public func callNumber(numberID: Int) async throws -> SFTwoFactorChallenge {
		Self.map(try await auth.callNumber(numberID: numberID))
	}

	/// Sends the pending code again with the same method.
	public func resendCode() async throws -> SFTwoFactorChallenge {
		Self.map(try await auth.resendCode())
	}

	/// Stops the current sign-in and clears the stored password.
	public func cancel() {
		auth.cancel()
	}

	// MARK: Mapping

	private static func map(_ result: AppleIDSignInResult) -> SFSignInResult {
		switch result {
		case .signedIn(let session):
			return .signedIn(map(session))
		case .needsTwoFactor(let challenge):
			return .needsTwoFactor(map(challenge))
		}
	}

	private static func map(_ session: AppleIDAuthSession) -> SFSignInSession {
		SFSignInSession(
			appleID: session.appleID,
			adsid: session.adsid,
			token: session.token,
			tokenExpiry: session.tokenExpiry,
			teams: session.teams.map { SFTeam(teamID: $0.teamID, name: $0.name, type: $0.type) },
			teamID: session.teamID,
			idmsToken: session.idmsToken,
			sessionKey: session.sessionKey,
			context: session.context,
			anisetteIdentity: session.anisetteIdentity
		)
	}

	private static func map(_ challenge: AppleIDTwoFactorChallenge) -> SFTwoFactorChallenge {
		SFTwoFactorChallenge(
			method: map(challenge.method),
			numbers: challenge.numbers.map { SFTrustedNumber(id: $0.id, number: $0.number, pushMode: $0.pushMode) },
			selectedNumberID: challenge.selectedNumberID,
			lastError: challenge.lastError
		)
	}

	private static func map(_ method: AppleIDTwoFactorMethod) -> SFTwoFactorMethod {
		switch method {
		case .device: return .device
		case .sms: return .sms
		case .voice: return .voice
		case .choose: return .choose
		}
	}
}
