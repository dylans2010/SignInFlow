//
//  AppleIDAuth.swift
//  SignFlowKit
//
//  Apple ID sign-in (GrandSlam + SRP + two-factor) for Apple ID Signing,
//  following SideInstaller's isideload implementation.
//

import Foundation
import CryptoKit
import CommonCrypto

// MARK: - Models

struct AppleIDTeam: Codable, Hashable, Identifiable {
	var teamID: String
	var name: String
	var type: String?

	var id: String { teamID }
}

struct AppleIDAuthSession: Codable {
	var appleID: String
	var adsid: String
	/// The `com.apple.gs.xcode.auth` app token, sent as `X-Apple-GS-Token`.
	var token: String
	var tokenExpiry: Date?
	var teams: [AppleIDTeam]
	var teamID: String
	/// What Apple sent at sign-in, kept so the developer token can be renewed
	/// without the password.
	var idmsToken: String?
	var sessionKey: Data?
	var context: Data?
	/// The anisette machine the token was issued to. A token only works with
	/// the identity that signed in.
	var anisetteIdentity: AnisetteIdentity?
}

struct AppleIDTrustedNumber: Hashable {
	var id: Int
	var number: String
	var pushMode: String
}

enum AppleIDTwoFactorMethod: Hashable {
	case device
	case sms
	case voice
	/// The last method failed and nothing is pending: let the user pick.
	case choose
}

struct AppleIDTwoFactorChallenge {
	var method: AppleIDTwoFactorMethod
	var numbers: [AppleIDTrustedNumber]
	var selectedNumberID: Int?
	var lastError: String?
}

enum AppleIDSignInResult {
	case signedIn(AppleIDAuthSession)
	case needsTwoFactor(AppleIDTwoFactorChallenge)
}

// MARK: - Sign-in

/// Runs one Apple ID sign-in. Hold one instance for the whole flow: it keeps
/// the password, the encrypted account data (`spd`) and the pending code
/// between steps.
final class AppleIDAuth {
	private let anisette: AnisetteProvider

	private var urlBag: [String: String] = [:]
	private var appleID = ""
	private var password = ""
	private var spd: [String: Any]?
	private var trustedNumbers: [AppleIDTrustedNumber] = []
	private var challenge: AppleIDTwoFactorChallenge?
	private var lastError: String?
	private var authAsMac = false
	private var isCancelled = false

	init(anisette: AnisetteProvider) {
		self.anisette = anisette
	}

	// MARK: Public flow

	func signIn(appleID: String, password: String) async throws -> AppleIDSignInResult {
		// Apple's SRP proof hashes the email in lower case. One typed with a
		// capital is turned down as a wrong password.
		self.appleID = appleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
		self.password = password
		self.spd = nil
		self.challenge = nil
		self.lastError = nil
		self.isCancelled = false

		guard !self.appleID.isEmpty, !password.isEmpty else {
			throw AppleIDError.invalidCredentials(nil)
		}

		try await loadURLBag()
		try ensureNotCancelled()

		let state = try await loginStep()
		try ensureNotCancelled()

		switch state {
		case .loggedIn:
			let session = try await makeSession()
			self.password = ""
			return .signedIn(session)
		case .needsDeviceCode:
			let numbers = await loadTrustedNumbers()
			let request = AppleIDTwoFactorChallenge(
				method: .device,
				numbers: numbers,
				selectedNumberID: nil,
				lastError: lastError
			)
			self.challenge = request
			_ = try? await requestCodeForDevices()
			return .needsTwoFactor(request)
		case .needsPhoneCode(let numberID):
			let numbers = await loadTrustedNumbers()
			let request = AppleIDTwoFactorChallenge(
				method: .sms,
				numbers: numbers,
				selectedNumberID: numberID,
				lastError: lastError
			)
			self.challenge = request
			let sent = try await requestPhoneCode(numberID: numberID, useVoice: false)
			return .needsTwoFactor(sent)
		}
	}

	/// Submits the code for the pending challenge and finishes the sign-in.
	func submit(code: String) async throws -> AppleIDAuthSession {
		try ensureNotCancelled()

		guard var pending = challenge else {
			throw AppleIDError.apple("No verification code was asked for.")
		}

		let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
		guard !trimmed.isEmpty else {
			throw AppleIDError.apple("Enter the verification code Apple sent you.")
		}

		do {
			switch pending.method {
			case .device, .choose:
				try await verifyDeviceCode(trimmed)
			case .sms, .voice:
				guard let numberID = pending.selectedNumberID else {
					throw AppleIDError.apple("Pick the number the code went to.")
				}
				try await verifyPhoneCode(trimmed, numberID: numberID, useVoice: pending.method == .voice)
			}
		} catch {
			lastError = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
			pending.lastError = lastError
			challenge = pending
			throw error
		}

		try ensureNotCancelled()

		// Apple asks for a fresh password proof once the second factor passed.
		let state = try await loginStep()
		guard case .loggedIn = state else {
			throw AppleIDError.apple("Apple asked for another verification code. Sign in again and use the newest code.")
		}

		let session = try await makeSession()
		self.password = ""
		self.challenge = nil
		return session
	}

	func sendCodeToDevices() async throws -> AppleIDTwoFactorChallenge {
		let numbers = await loadTrustedNumbers()
		let request = try await requestCodeForDevices()
		var updated = request
		updated.numbers = numbers
		challenge = updated
		return updated
	}

	func sendCodeBySMS(numberID: Int) async throws -> AppleIDTwoFactorChallenge {
		try await requestPhoneCode(numberID: numberID, useVoice: false)
	}

	func callNumber(numberID: Int) async throws -> AppleIDTwoFactorChallenge {
		try await requestPhoneCode(numberID: numberID, useVoice: true)
	}

	func resendCode() async throws -> AppleIDTwoFactorChallenge {
		guard let challenge else {
			throw AppleIDError.apple("There is no code to send again.")
		}

		switch challenge.method {
		case .device, .choose:
			return try await requestCodeForDevices()
		case .sms, .voice:
			guard let numberID = challenge.selectedNumberID else {
				throw AppleIDError.apple("Pick the number the code went to.")
			}
			return try await requestPhoneCode(numberID: numberID, useVoice: challenge.method == .voice)
		}
	}

	func cancel() {
		isCancelled = true
		password = ""
		spd = nil
		challenge = nil
	}

	// MARK: Password proof

	private enum LoginState {
		case loggedIn
		case needsDeviceCode
		case needsPhoneCode(Int)
	}

	private func loginStep() async throws -> LoginState {
		let gsService = try url(for: "gsService")
		let anisetteData = try await anisette.headers()
		let cpd = Self.clientProvidedData(from: anisetteData)

		let srp = SRPClient(username: appleID, password: password)
		let publicKey = srp.publicKey

		let initBody: [String: Any] = [
			"Header": ["Version": "1.0.1"],
			"Request": [
				"A2k": publicKey,
				"cpd": cpd,
				"o": "init",
				"ps": ["s2k"],
				"u": appleID
			]
		]

		let initial = try await plistRequest(url: gsService, body: initBody, anisette: anisetteData)
		let first = try response(of: initial, isLoginStep: true)

		guard
			let salt = Self.data(first["s"]),
			let serverPublicKey = Self.data(first["B"]),
			let iterations = Self.int(first["i"]),
			let context = Self.string(first["c"]),
			let protocolVersion = Self.string(first["sp"])
		else {
			throw AppleIDError.apple("Apple's sign-in answer was incomplete.")
		}

		guard protocolVersion == "s2k" else {
			throw AppleIDError.apple("Apple picked the \(protocolVersion) sign-in variant, which SignFlowKit does not use.")
		}

		let proof: SRPProof
		do {
			proof = try srp.proof(salt: salt, serverPublicKey: serverPublicKey, iterations: iterations)
		} catch {
			throw AppleIDError.apple("Unable to make the request to check your password.")
		}

		let completeBody: [String: Any] = [
			"Header": ["Version": "1.0.1"],
			"Request": [
				"M1": proof.clientProof,
				"c": context,
				"cpd": cpd,
				"o": "complete",
				"u": appleID
			]
		]

		var request = try makePlistRequest(url: gsService, body: completeBody, anisette: anisetteData)
		request.setValue("close", forHTTPHeaderField: "Connection")
		let completed = try await AppleIDHTTP.plist(for: request)
		let second = try response(of: completed, isLoginStep: true)

		if let serverProof = Self.data(second["M2"]), !serverProof.isEmpty {
			guard serverProof == proof.serverProof else {
				throw AppleIDError.apple("Apple's answer did not prove the sign-in could be trusted.")
			}
		}

		guard let encryptedSPD = Self.data(second["spd"]) else {
			throw AppleIDError.apple("Apple did not send the account data.")
		}

		let decrypted = try Self.decryptSPD(encryptedSPD, sessionKey: proof.sessionKey)
		spd = try AppleIDPlist.object(from: decrypted)

		let status = second["Status"] as? [String: Any] ?? completed["Status"] as? [String: Any] ?? [:]
		return Self.state(after: status)
	}

	private static func state(after status: [String: Any]) -> LoginState {
		if let next = string(status["au"]) {
			switch next {
			case "trustedDeviceSecondaryAuth":
				return .needsDeviceCode
			// Apple names no number: start from the first trusted one.
			case "secondaryAuth":
				return .needsPhoneCode(0)
			// No two-factor set up on this account.
			case "repair":
				return .loggedIn
			default:
				return .loggedIn
			}
		}

		// A code was pushed to the trusted devices unasked.
		if int(status["hsc"]) == 409 {
			return .needsDeviceCode
		}

		return .loggedIn
	}

	// MARK: Two-factor

	private func requestCodeForDevices() async throws -> AppleIDTwoFactorChallenge {
		let url = try url(for: "trustedDeviceSecondaryAuth")
		let numbers = await loadTrustedNumbers()

		do {
			let (status, data) = try await authRequest(
				method: "GET",
				url: url,
				isJSON: false,
				body: nil,
				extraHeaders: [:]
			)
			if !(200..<300).contains(status) {
				lastError = Self.text(of: data) ?? "Apple did not send a code to your devices."
			}
		} catch let error as AppleIDError {
			if case .network = error { throw error }
			// A refused request may still have pushed a code. Let the user
			// enter it, or pick another method.
			lastError = error.localizedDescription
		}

		let request = AppleIDTwoFactorChallenge(
			method: .device,
			numbers: numbers,
			selectedNumberID: nil,
			lastError: lastError
		)
		challenge = request
		return request
	}

	private func requestPhoneCode(numberID: Int, useVoice: Bool) async throws -> AppleIDTwoFactorChallenge {
		let numbers = await loadTrustedNumbers()
		let resolvedID = Self.resolve(numberID: numberID, in: numbers)

		let body: [String: Any] = [
			"phoneNumber": ["id": resolvedID],
			"mode": useVoice ? "voice" : "sms"
		]

		let payload = try JSONSerialization.data(withJSONObject: body)
		let (status, data) = try await authRequest(
			method: "PUT",
			url: URL(string: "https://gsa.apple.com/auth/verify/phone")!,
			isJSON: true,
			body: payload,
			extraHeaders: [:]
		)

		var message: String?
		if !(200..<300).contains(status) {
			message = Self.serviceError(in: data) ?? Self.text(of: data)
				?? "Apple did not send a code to your number."
		}

		// Apple's challenge may name another of the account's numbers.
		if let other = Self.challengeNumber(in: data), other != resolvedID, numbers.contains(where: { $0.id == other }) {
			let request = AppleIDTwoFactorChallenge(
				method: useVoice ? .voice : .sms,
				numbers: numbers,
				selectedNumberID: other,
				lastError: message
			)
			challenge = request
			return request
		}

		let request = AppleIDTwoFactorChallenge(
			method: useVoice ? .voice : .sms,
			numbers: numbers,
			selectedNumberID: resolvedID,
			lastError: message
		)
		lastError = message
		challenge = request
		return request
	}

	private func verifyDeviceCode(_ code: String) async throws {
		let url = try url(for: "validateCode")

		let (status, data) = try await authRequest(
			method: "GET",
			url: url,
			isJSON: false,
			body: nil,
			extraHeaders: ["security-code": code]
		)

		guard (200..<300).contains(status) else {
			throw AppleIDError.apple(Self.serviceError(in: data) ?? "Apple refused the verification code.")
		}

		let response = try AppleIDPlist.object(from: data)
		let statusDictionary = (response["Status"] as? [String: Any])
			?? (response["Response"] as? [String: Any])?["Status"] as? [String: Any]
			?? [:]
		if let code = Self.int(statusDictionary["ec"]), code != 0 {
			if code == -21669 {
				throw AppleIDError.apple("The verification code is not correct. Try again.")
			}
			throw AppleIDError.apple(Self.string(statusDictionary["em"]) ?? "Apple refused the verification code.")
		}
	}

	private func verifyPhoneCode(_ code: String, numberID: Int, useVoice: Bool) async throws {
		let body: [String: Any] = [
			"securityCode": ["code": code],
			"phoneNumber": ["id": numberID],
			"mode": useVoice ? "voice" : "sms"
		]

		let payload = try JSONSerialization.data(withJSONObject: body)
		let (status, data) = try await authRequest(
			method: "POST",
			url: URL(string: "https://gsa.apple.com/auth/verify/phone/securitycode")!,
			isJSON: true,
			body: payload,
			extraHeaders: [:]
		)

		guard (200..<300).contains(status) else {
			let message = Self.serviceError(in: data) ?? "Apple refused the verification code."
			if message.contains("-21669") || message.lowercased().contains("incorrect") {
				throw AppleIDError.apple("The verification code is not correct. Try again.")
			}
			throw AppleIDError.apple(message)
		}
	}

	private func loadTrustedNumbers() async -> [AppleIDTrustedNumber] {
		guard trustedNumbers.isEmpty else { return trustedNumbers }
		guard spd != nil else { return [] }

		do {
			let (status, data) = try await authRequest(
				method: "GET",
				url: URL(string: "https://gsa.apple.com/auth")!,
				isJSON: true,
				body: nil,
				extraHeaders: [:]
			)
			guard (200..<300).contains(status),
				  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
				  let list = json["trustedPhoneNumbers"] as? [[String: Any]] else {
				return []
			}

			trustedNumbers = list.compactMap { entry in
				guard let id = Self.int(entry["id"]) else { return nil }
				let number = Self.string(entry["numberWithDialCode"]) ?? ""
				let mode = Self.string(entry["pushMode"]) ?? ""
				return AppleIDTrustedNumber(id: id, number: number, pushMode: mode)
			}
			return trustedNumbers
		} catch {
			return []
		}
	}

	// MARK: Session

	private func makeSession() async throws -> AppleIDAuthSession {
		guard let spd else {
			throw AppleIDError.apple("Apple did not send the account data.")
		}

		guard let adsid = Self.string(spd["adsid"]) else {
			throw AppleIDError.apple("Apple did not say which account signed in.")
		}

		let token = try await appToken(app: "com.apple.gs.xcode.auth", spd: spd)

		return AppleIDAuthSession(
			appleID: appleID,
			adsid: adsid,
			token: token.token,
			tokenExpiry: token.expiry,
			teams: [],
			teamID: "",
			idmsToken: Self.string(spd["GsIdmsToken"]),
			sessionKey: Self.data(spd["sk"]),
			context: Self.data(spd["c"]),
			anisetteIdentity: anisette.identity
		)
	}

	private func appToken(app: String, spd: [String: Any]) async throws -> (token: String, expiry: Date?) {
		guard
			let adsid = Self.string(spd["adsid"]),
			let authToken = Self.string(spd["GsIdmsToken"]),
			let sessionKey = Self.data(spd["sk"]),
			let context = Self.data(spd["c"])
		else {
			throw AppleIDError.apple("Apple did not send everything needed for the developer token.")
		}

		let checksum = Self.hmac(sessionKey, "apptokens" + adsid + app)
		let anisetteData = try await anisette.headers()

		let body: [String: Any] = [
			"Header": ["Version": "1.0.1"],
			"Request": [
				"app": [app],
				"c": context,
				"checksum": Data(checksum),
				"cpd": Self.clientProvidedData(from: anisetteData),
				"o": "apptokens",
				"t": authToken,
				"u": adsid
			]
		]

		let answer = try await plistRequest(url: try url(for: "gsService"), body: body, anisette: anisetteData)
		let result = try response(of: answer, isLoginStep: false)

		guard let encrypted = Self.data(result["et"]) else {
			throw AppleIDError.apple("Apple did not send a developer token.")
		}

		// Apple gives the expiry in milliseconds since 1970, or as a duration
		// in seconds. Both are read.

		let decrypted = try Self.decryptGCM(encrypted, key: sessionKey)
		let tokenPlist = try AppleIDPlist.object(from: decrypted)

		let statusCode = Self.int(tokenPlist["status-code"]) ?? 0
		guard statusCode == 200 else {
			throw AppleIDError.apple("Apple refused the developer token (status \(statusCode)).")
		}

		guard
			let apps = tokenPlist["t"] as? [String: Any],
			let appEntry = apps[app] as? [String: Any],
			let token = Self.string(appEntry["token"])
		else {
			throw AppleIDError.apple("Apple did not send a developer token.")
		}

		let expiry = Self.expiryDate(from: Self.int(appEntry["expiry"]))
			?? Self.int(appEntry["duration"]).flatMap { $0 > 0 ? Date().addingTimeInterval(TimeInterval($0)) : nil }
		return (token, expiry)
	}

	// MARK: URL bag

	private func loadURLBag() async throws {
		if urlBag["gsService"] != nil { return }

		let anisetteData = try await anisette.headers()
		var request = URLRequest(url: URL(string: "https://gsa.apple.com/grandslam/GsService2/lookup")!)
		request.httpMethod = "GET"
		request.setValue("text/x-xml-plist", forHTTPHeaderField: "Accept")
		request.setValue("14.2 (14C18)", forHTTPHeaderField: "X-Xcode-Version")
		request.setValue("com.apple.gs.xcode.auth", forHTTPHeaderField: "X-Apple-App-Info")
		anisetteData.apply(to: &request)

		let (data, http) = try await AppleIDHTTP.data(for: request)
		guard (200..<300).contains(http.statusCode) else {
			throw AppleIDError.apple("Apple did not answer the sign-in lookup (HTTP \(http.statusCode)).")
		}

		let plist = try AppleIDPlist.object(from: data)
		guard let urls = plist["urls"] as? [String: Any] else {
			throw AppleIDError.apple("Apple's sign-in lookup named no endpoints.")
		}

		urlBag = urls.reduce(into: [:]) { result, entry in
			if let value = entry.value as? String {
				result[entry.key] = value
			}
		}

		for key in ["gsService", "trustedDeviceSecondaryAuth", "validateCode"] where urlBag[key] == nil {
			throw AppleIDError.apple("Apple's sign-in lookup did not include \(key).")
		}
	}

	private func url(for key: String) throws -> URL {
		guard let raw = urlBag[key], let url = URL(string: raw) else {
			throw AppleIDError.apple("Apple's sign-in lookup did not include \(key).")
		}
		return url
	}

	// MARK: Requests

	static func clientProvidedData(from anisette: AnisetteHeaders) -> [String: Any] {
		[
			"bootstrap": "true",
			"icscrec": "true",
			"loc": "en_US",
			"pbe": "false",
			"prkgen": "true",
			"svct": "iCloud",
			"X-Mme-Device-Id": anisette.deviceUniqueIdentifier,
			"X-Apple-I-MD": anisette.oneTimePassword,
			"X-Apple-I-MD-M": anisette.machineID
		]
	}

	private func makePlistRequest(url: URL, body: [String: Any], anisette: AnisetteHeaders) throws -> URLRequest {
		var request = AppleIDHTTP.post(
			url,
			body: try AppleIDPlist.data(body),
			contentType: "text/x-xml-plist",
			headers: [
				"X-Xcode-Version": "14.2 (14C18)",
				"X-Apple-App-Info": "com.apple.gs.xcode.auth"
			]
		)
		anisette.apply(to: &request)
		return request
	}

	private func plistRequest(url: URL, body: [String: Any], anisette: AnisetteHeaders) async throws -> [String: Any] {
		try await AppleIDHTTP.plist(for: makePlistRequest(url: url, body: body, anisette: anisette))
	}

	/// A page under `gsa.apple.com/auth`, with the identity token from the
	/// account data. A bare 403 is asked again as a Mac, as isideload does.
	private func authRequest(
		method: String,
		url: URL,
		isJSON: Bool,
		body: Data?,
		extraHeaders: [String: String]
	) async throws -> (status: Int, data: Data) {
		guard let spd,
			  let adsid = Self.string(spd["adsid"]),
			  let authToken = Self.string(spd["GsIdmsToken"]) else {
			throw AppleIDError.apple("The account data is missing, so Apple cannot check a code.")
		}

		var attempt = 0
		while true {
			attempt += 1
			try ensureNotCancelled()

			var anisetteData = try await anisette.headers()
			if authAsMac {
				anisetteData.clientInfo = AppleIDClientInfo.mac
				anisetteData.userAgent = AppleIDClientInfo.macUserAgent
			}
			anisetteData.identityToken = Data("\(adsid):\(authToken)".utf8).base64EncodedString()

			var request = URLRequest(url: url)
			request.httpMethod = method
			request.httpBody = body
			request.timeoutInterval = 30
			request.setValue(isJSON ? "application/json" : "text/x-xml-plist", forHTTPHeaderField: "Content-Type")
			request.setValue(isJSON ? "application/json" : "text/x-xml-plist", forHTTPHeaderField: "Accept")
			for (key, value) in extraHeaders {
				request.setValue(value, forHTTPHeaderField: key)
			}
			anisetteData.apply(to: &request)

			let (data, http) = try await AppleIDHTTP.data(for: request)

			if http.statusCode == 403, !authAsMac, Self.serviceError(in: data) == nil, attempt < 2 {
				authAsMac = true
				continue
			}

			return (http.statusCode, data)
		}
	}

	// MARK: Responses

	/// The `Response` dictionary of a GrandSlam answer, or Apple's error.
	private func response(of plist: [String: Any], isLoginStep: Bool) throws -> [String: Any] {
		let response = plist["Response"] as? [String: Any]
		let status = (plist["Status"] as? [String: Any])
			?? (response?["Status"] as? [String: Any])

		if let status, let code = Self.int(status["ec"]), code != 0 {
			let message = Self.string(status["em"]) ?? "Apple refused the sign-in (error \(code))."
			if isLoginStep, code == -20101 || code == -20100 {
				throw AppleIDError.invalidCredentials(message)
			}
			throw AppleIDError.apple(message)
		}

		guard let response else {
			throw AppleIDError.apple("Apple sent an answer that could not be read.")
		}

		return response
	}

	private func ensureNotCancelled() throws {
		if isCancelled {
			throw AppleIDError.cancelled
		}
	}

	// MARK: Parsing helpers

	private static func resolve(numberID: Int, in numbers: [AppleIDTrustedNumber]) -> Int {
		if numbers.contains(where: { $0.id == numberID }) { return numberID }
		return numbers.first?.id ?? numberID
	}

	private static func text(of data: Data) -> String? {
		let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
		guard let text, !text.isEmpty else { return nil }
		return String(text.prefix(300))
	}

	/// Apple's own message from a JSON `serviceErrors` answer.
	private static func serviceError(in data: Data) -> String? {
		guard
			let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
			let errors = json["serviceErrors"] as? [[String: Any]],
			let first = errors.first
		else {
			return nil
		}

		let code = string(first["code"]) ?? ""
		let title = string(first["title"]) ?? ""
		let message = string(first["message"]) ?? ""

		let text = [title, message].filter { !$0.isEmpty }.joined(separator: " - ")
		return text.isEmpty ? (code.isEmpty ? nil : "Apple error \(code)") : "\(code) \(text)"
	}

	private static func challengeNumber(in data: Data) -> Int? {
		guard
			let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
			let number = json["trustedPhoneNumber"] as? [String: Any]
		else {
			return nil
		}
		return int(number["id"])
	}

	static func string(_ value: Any?) -> String? {
		if let string = value as? String { return string }
		if let string = value as? NSString { return string as String }
		return nil
	}

	static func int(_ value: Any?) -> Int? {
		if let int = value as? Int { return int }
		if let number = value as? NSNumber { return number.intValue }
		if let string = value as? String { return Int(string) }
		return nil
	}

	/// An app token's `expiry` as a date. Apple sends it in milliseconds since
	/// 1970; a value in seconds is read too.
	static func expiryDate(from value: Int?) -> Date? {
		guard let value else { return nil }
		if value >= 100_000_000_000 {
			return Date(timeIntervalSince1970: TimeInterval(value) / 1000)
		}
		if value >= 1_000_000_000 {
			return Date(timeIntervalSince1970: TimeInterval(value))
		}
		return nil
	}

	static func data(_ value: Any?) -> Data? {
		if let data = value as? Data { return data }
		if let string = value as? String { return Data(base64Encoded: string) }
		return nil
	}

	// MARK: Crypto helpers

	static func hmac(_ key: Data, _ message: String) -> Data {
		let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: key))
		return Data(mac)
	}

	/// The account data Apple sends with a password proof: AES-256-CBC with a
	/// key and IV taken from the sign-in key.
	static func decryptSPD(_ data: Data, sessionKey: Data) throws -> Data {
		let key = hmac(sessionKey, "extra data key:")
		let iv = hmac(sessionKey, "extra data iv:").prefix(16)

		guard key.count == kCCKeySizeAES256 else {
			throw AppleIDError.apple("Apple's sign-in key was not the expected size.")
		}

		var output = Data(count: data.count + kCCBlockSizeAES128)
		let capacity = output.count
		var length = 0

		let status = output.withUnsafeMutableBytes { outputBytes in
			data.withUnsafeBytes { dataBytes in
				key.withUnsafeBytes { keyBytes in
					iv.withUnsafeBytes { ivBytes in
						CCCrypt(
							CCOperation(kCCDecrypt),
							CCAlgorithm(kCCAlgorithmAES),
							CCOptions(kCCOptionPKCS7Padding),
							keyBytes.baseAddress,
							key.count,
							ivBytes.baseAddress,
							dataBytes.baseAddress,
							data.count,
							outputBytes.baseAddress,
							capacity,
							&length
						)
					}
				}
			}
		}

		guard status == kCCSuccess else {
			throw AppleIDError.apple("Unable to read the account data Apple sent.")
		}

		return output.prefix(length)
	}

	/// Apple's app token: `XYZ` marker, 16-byte IV, then ciphertext and tag.
	static func decryptGCM(_ data: Data, key: Data) throws -> Data {
		guard data.count > 3 + 16 + 16, data.prefix(3) == Data("XYZ".utf8) else {
			throw AppleIDError.apple("Apple's developer token was in an unknown format.")
		}

		let header = data.prefix(3)
		let iv = data.dropFirst(3).prefix(16)
		let sealed = data.dropFirst(19)

		do {
			let box = try AES.GCM.SealedBox(
				nonce: AES.GCM.Nonce(data: iv),
				ciphertext: sealed.dropLast(16),
				tag: sealed.suffix(16)
			)
			return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: header)
		} catch {
			throw AppleIDError.apple("Unable to read the developer token Apple sent.")
		}
	}
}
