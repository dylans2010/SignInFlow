//
//  AnisetteProvider.swift
//  SignFlowKit
//
//  A client for remote anisette v3 servers, which make the device-attestation
//  data Apple's authentication endpoints require. The flow and the messages
//  follow SideInstaller's `remote_v3` module (isideload), so the headers here
//  are the ones Apple accepts for an Xcode sign-in.
//
//  An identity is provisioned once per server and kept: Apple ties a sign-in
//  token to the machine the anisette data names, and a new identity is a new
//  machine, which costs the account another two-factor prompt.
//

import Foundation
import CryptoKit
import os

// MARK: - Identity

/// The provisioned anisette identity: what the server knows this "machine" as.
/// Serialized as JSON, so the `Data` fields are base64 in storage.
public struct AnisetteIdentity: Codable, Sendable, Hashable {
	/// 16 bytes: the keychain identifier the server provisions with Apple.
	public var identifier: Data
	/// Apple's provisioning blob, as the server returned it.
	public var adiPB: Data
	/// The machine's UUID, from `identifier`'s bytes.
	public var deviceID: String
	/// The client info this identity was provisioned as. Apple answers a
	/// sign-in that reports a different client with -22410.
	public var provisionedAs: String

	public init(identifier: Data, adiPB: Data, deviceID: String, provisionedAs: String) {
		self.identifier = identifier
		self.adiPB = adiPB
		self.deviceID = deviceID
		self.provisionedAs = provisionedAs
	}
}

extension AnisetteIdentity {
	/// A machine UUID in the form Rust's `Uuid::to_string` writes, since the
	/// identifiers were made by SideInstaller's own code.
	static func deviceIdentifier(for identifier: Data) -> String {
		let bytes = [UInt8](identifier.prefix(16))
		guard bytes.count == 16 else { return UUID().uuidString.lowercased() }
		let hex = bytes.map { String(format: "%02x", $0) }.joined()
		let ranges = [0..<8, 8..<12, 12..<16, 16..<20, 20..<32]
		let groups = ranges.map { range -> String in
			let start = hex.index(hex.startIndex, offsetBy: range.lowerBound)
			let end = hex.index(hex.startIndex, offsetBy: range.upperBound)
			return String(hex[start..<end])
		}
		return groups.joined(separator: "-")
	}

	/// `X-Apple-I-MD-LU`: the SHA-256 of the identifier, hex encoded.
	var localUserIDHex: String {
		let digest = SHA256.hash(data: identifier)
		return digest.map { String(format: "%02x", $0) }.joined()
	}
}

// MARK: - Provider

final class AnisetteProvider {
	/// Servers known to run a library Apple still accepts a sign-in through,
	/// most likely to work first. The pool picks a server for each identity.
	static let servers: [(name: String, url: String)] = [
		("lillq (pool)", "https://anisette.lillq.me"),
		("StikStore (Mac ADI)", "https://ani3.stikstore.app"),
		("StikStore 2 (Mac ADI)", "https://ani2.stikstore.app"),
		("iLoader (Mac ADI)", "https://ani.iloader.app"),
		("SideStore (New)", "https://new.ani.sidestore.io"),
		("jkcoxson (Mac ADI)", "https://mac-ani.jkcoxson.com"),
		("SideStore", "https://ani.sidestore.io")
	]

	static let defaultServerURL = "https://anisette.lillq.me"

	private static let identityKey = "signflowkit.anisette.identity"

	private let defaults = UserDefaults.standard

	private struct State {
		var serverURL: String
		var identity: AnisetteIdentity?
		var client: (clientInfo: String, userAgent: String)?
	}

	private let state: OSAllocatedUnfairLock<State>

	init(serverURL: String = AnisetteProvider.defaultServerURL) {
		self.state = OSAllocatedUnfairLock(initialState: State(
			serverURL: Self.normalized(serverURL),
			identity: Self.loadIdentity(from: UserDefaults.standard),
			client: nil
		))
	}

	/// The server to make anisette data with. Changing it drops what is known
	/// about the old one, since identities are per server library.
	var serverURL: String {
		get { state.withLock { $0.serverURL } }
		set {
			let value = Self.normalized(newValue)
			state.withLock { current in
				guard current.serverURL != value else { return }
				current.serverURL = value
				current.client = nil
			}
		}
	}

	/// The identity in use, once one is provisioned.
	var identity: AnisetteIdentity? {
		state.withLock { $0.identity }
	}

	func setIdentity(_ identity: AnisetteIdentity?) {
		state.withLock { $0.identity = identity }

		if let identity, let data = try? JSONEncoder().encode(identity) {
			defaults.set(data, forKey: Self.identityKey)
		} else {
			defaults.removeObject(forKey: Self.identityKey)
		}
	}

	/// Forgets the identity, after a server refused it. The next request makes
	/// a new one.
	func invalidateIdentity() {
		setIdentity(nil)
	}
}

// MARK: - Headers

extension AnisetteProvider {
	/// Anisette headers for one request. Provisions the identity first when
	/// there is none, or when the server will not take the stored one.
	///
	/// With `using`, the identity that signed in is used and kept, even when
	/// its client info differs from what the server reports now: Apple ties
	/// a developer token to the identity it was issued to.
	func headers(using preferred: AnisetteIdentity? = nil) async throws -> AnisetteHeaders {
		let client = try await clientInfo()
		let server = serverURL

		let active = preferred ?? identity
		if let active, preferred != nil || active.provisionedAs == client.clientInfo {
			if identity?.identifier != active.identifier {
				setIdentity(active)
			}
			do {
				return try await headerData(for: active, client: client, server: server)
			} catch AppleIDError.anisette(let message) where Self.isNotProvisioned(message) {
				invalidateIdentity()
			}
		}

		// A machine Apple must see as this client: provision a new identity.
		let identity = try await provision(client: client, server: server)
		setIdentity(identity)

		return try await headerData(for: identity, client: client, server: server)
	}

	/// What the server says it is used to making data for, resolved to a
	/// client Apple will accept.
	private func clientInfo() async throws -> (clientInfo: String, userAgent: String) {
		if let cached = state.withLock({ $0.client }) { return cached }

		guard let url = URL(string: serverURL + "/v3/client_info") else {
			throw AppleIDError.anisette("The anisette server address is not valid.")
		}

		var request = URLRequest(url: url)
		request.httpMethod = "GET"
		request.timeoutInterval = 30

		let response = try await AppleIDHTTP.json(for: request)

		let resolved = AppleIDClientInfo.resolved(
			clientInfo: (response["client_info"] as? String) ?? "",
			userAgent: (response["user_agent"] as? String) ?? ""
		)

		state.withLock { $0.client = resolved }

		return resolved
	}

	/// `POST /v3/get_headers`: one-time password for the identity.
	private func headerData(
		for identity: AnisetteIdentity,
		client: (clientInfo: String, userAgent: String),
		server: String
	) async throws -> AnisetteHeaders {
		guard let url = URL(string: server + "/v3/get_headers") else {
			throw AppleIDError.anisette("The anisette server address is not valid.")
		}

		let body: [String: Any] = [
			"identifier": identity.identifier.base64EncodedString(),
			"adi_pb": identity.adiPB.base64EncodedString()
		]

		var request = URLRequest(url: url)
		request.httpMethod = "POST"
		request.timeoutInterval = 30
		request.setValue("application/json", forHTTPHeaderField: "Content-Type")
		request.setValue("application/json", forHTTPHeaderField: "Accept")
		request.httpBody = try JSONSerialization.data(withJSONObject: body)

		let response = try await AppleIDHTTP.json(for: request)

		if let result = response["result"] as? String, result == "GetHeadersError" {
			let message = (response["message"] as? String) ?? "The anisette server refused the request."
			throw AppleIDError.anisette(message)
		}

		guard
			let machineID = response["X-Apple-I-MD-M"] as? String,
			let oneTimePassword = response["X-Apple-I-MD"] as? String,
			let routingInfo = response["X-Apple-I-MD-RINFO"] as? String
		else {
			throw AppleIDError.anisette("The anisette server sent headers that could not be read.")
		}

		return AnisetteHeaders(
			machineID: machineID,
			oneTimePassword: oneTimePassword,
			routingInfo: routingInfo,
			deviceUniqueIdentifier: identity.deviceID,
			localUserID: identity.localUserIDHex,
			machineSerialNumber: "0",
			clientInfo: client.clientInfo,
			userAgent: client.userAgent,
			identityToken: nil
		)
	}

	/// Whether a server's message means "this identity is not provisioned
	/// here": another library's identity, or one too large for it.
	static func isNotProvisioned(_ message: String) -> Bool {
		message.contains("-45061") || message.lowercased().contains("adi_pb too large")
	}
}

// MARK: - Provisioning

extension AnisetteProvider {
	/// Provisions a new identity over the server's provisioning socket, which
	/// hands Apple's own provisioning requests to this side: `midStartProvisioning`
	/// and `midFinishProvisioning` come from GrandSlam's URL bag.
	private func provision(
		client: (clientInfo: String, userAgent: String),
		server: String
	) async throws -> AnisetteIdentity {
		let bag = try await URLBag.fetch(client: client)

		guard
			let startURL = bag["midStartProvisioning"],
			let finishURL = bag["midFinishProvisioning"]
		else {
			throw AppleIDError.anisette("Apple's provisioning addresses were not in the answer.")
		}

		let identifier = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
		// This machine, as a UUID, and its hashed identifier: what the
		// provisioning requests name it by.
		let deviceID = AnisetteIdentity.deviceIdentifier(for: identifier)

		guard
			let socketURL = URL(string: Self.webSocketURL(for: server + "/v3/provisioning_session"))
		else {
			throw AppleIDError.anisette("The anisette server address is not valid.")
		}

		var request = URLRequest(url: socketURL)
		request.timeoutInterval = 60
		let socket = URLSession.shared.webSocketTask(with: request)
		socket.resume()
		defer { socket.cancel(with: .normalClosure, reason: nil) }

		let provisioningHeaders = [
			"X-Apple-I-MD-LU": Self.localUserIDHex(for: identifier),
			"X-Mme-Device-Id": deviceID
		]

		while true {
			let message: URLSessionWebSocketTask.Message
			do {
				message = try await socket.receive()
			} catch {
				throw AppleIDError.anisette("The anisette server closed the provisioning session.")
			}

			guard let text = Self.text(of: message) else { continue }
			guard let object = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] else {
				continue
			}

			let result = (object["result"] as? String) ?? ""

			switch result {
			case "GiveIdentifier":
				let payload: [String: Any] = ["identifier": identifier.base64EncodedString()]
				try await Self.send(payload, over: socket)

			case "GiveStartProvisioningData":
				let response = try await URLBag.plistRequest(
					url: startURL,
					request: [:],
					extraHeaders: provisioningHeaders,
					client: client
				)
				guard let spim = response["spim"] as? String else {
					throw AppleIDError.anisette("Apple did not send the start of the provisioning data.")
				}
				try await Self.send(["spim": spim], over: socket)

			case "GiveEndProvisioningData":
				guard let cpim = object["cpim"] as? String else {
					throw AppleIDError.anisette("The anisette server sent no provisioning data to finish.")
				}
				let response = try await URLBag.plistRequest(
					url: finishURL,
					request: ["cpim": cpim],
					extraHeaders: provisioningHeaders,
					client: client
				)
				guard
					let ptm = response["ptm"] as? String,
					let tk = response["tk"] as? String
				else {
					throw AppleIDError.anisette("Apple did not send the end of the provisioning data.")
				}
				try await Self.send(["ptm": ptm, "tk": tk], over: socket)

			case "ProvisioningSuccess":
				guard
					let encoded = object["adi_pb"] as? String,
					let adiPB = Data(base64Encoded: encoded)
				else {
					throw AppleIDError.anisette("The anisette server sent provisioning data that could not be read.")
				}

				return AnisetteIdentity(
					identifier: identifier,
					adiPB: adiPB,
					deviceID: deviceID,
					provisionedAs: client.clientInfo
				)

			case "Timeout":
				throw AppleIDError.anisette("The anisette server ran out of time provisioning this device.")

			case "InvalidIdentifier":
				throw AppleIDError.anisette("The anisette server refused this device's identifier.")

			case "StartProvisioningError", "EndProvisioningError":
				let detail = (object["message"] as? String) ?? ""
				throw AppleIDError.anisette(
					detail.isEmpty
						? "Apple refused to provision this device."
						: detail
				)

			default:
				continue
			}
		}
	}

	/// `X-Apple-I-MD-LU`: the SHA-256 of the identifier, hex encoded.
	private static func localUserIDHex(for identifier: Data) -> String {
		SHA256.hash(data: identifier).map { String(format: "%02x", $0) }.joined()
	}

	private static func send(_ object: [String: Any], over socket: URLSessionWebSocketTask) async throws {
		guard let data = try? JSONSerialization.data(withJSONObject: object),
			  let text = String(data: data, encoding: .utf8) else {
			throw AppleIDError.anisette("Unable to answer the anisette server.")
		}
		try await socket.send(.string(text))
	}

	private static func text(of message: URLSessionWebSocketTask.Message) -> String? {
		switch message {
		case .string(let text):
			return text
		case .data(let data):
			return String(data: data, encoding: .utf8)
		@unknown default:
			return nil
		}
	}

	private static func webSocketURL(for url: String) -> String {
		if url.hasPrefix("https://") {
			return "wss://" + url.dropFirst("https://".count)
		}
		if url.hasPrefix("http://") {
			return "ws://" + url.dropFirst("http://".count)
		}
		return url
	}

	private static func normalized(_ url: String) -> String {
		var value = url.trimmingCharacters(in: .whitespacesAndNewlines)
		while value.hasSuffix("/") { value.removeLast() }
		return value
	}

	private static func loadIdentity(from defaults: UserDefaults) -> AnisetteIdentity? {
		guard let data = defaults.data(forKey: identityKey) else { return nil }
		return try? JSONDecoder().decode(AnisetteIdentity.self, from: data)
	}
}

// MARK: - URL bag

/// GrandSlam's URL bag: the addresses sign-in and provisioning live at.
private enum URLBag {
	static let lookup = "https://gsa.apple.com/grandslam/GsService2/lookup"

	/// The addresses GrandSlam hands out, keyed as Apple names them.
	static func fetch(client: (clientInfo: String, userAgent: String)) async throws -> [String: String] {
		var request = URLRequest(url: URL(string: lookup)!)
		request.httpMethod = "GET"
		request.timeoutInterval = 30
		for (key, value) in headers(client: client) {
			request.setValue(value, forHTTPHeaderField: key)
		}

		let response = try await AppleIDHTTP.plist(for: request)

		guard let urls = response["urls"] as? [String: Any] else {
			throw AppleIDError.anisette("Apple did not send its sign-in addresses.")
		}

		var bag: [String: String] = [:]
		for (key, value) in urls {
			if let string = value as? String {
				bag[key] = string
			}
		}
		return bag
	}

	/// POST `request` as a plist to `url` and return the answer's `Response`,
	/// which is where Apple puts the fields.
	static func plistRequest(
		url: String,
		request body: [String: Any],
		extraHeaders: [String: String],
		client: (clientInfo: String, userAgent: String)
	) async throws -> [String: Any] {
		guard let url = URL(string: url) else {
			throw AppleIDError.anisette("Apple sent a sign-in address that could not be used.")
		}

		let body: [String: Any] = ["Header": [:], "Request": body]
		let data = try AppleIDPlist.data(body)

		var request = AppleIDHTTP.post(
			url,
			body: data,
			contentType: "text/x-xml-plist",
			headers: headers(client: client).merging(extraHeaders) { _, new in new }
		)
		request.timeoutInterval = 30

		let response = try await AppleIDHTTP.plist(for: request)
		try AppleIDPlist.checkStatus(response)

		return (response["Response"] as? [String: Any]) ?? response
	}

	private static func headers(client: (clientInfo: String, userAgent: String)) -> [String: String] {
		[
			"X-Mme-Client-Info": client.clientInfo,
			"User-Agent": client.userAgent,
			"X-Xcode-Version": "14.2 (14C18)",
			"X-Apple-App-Info": "com.apple.gs.xcode.auth"
		]
	}
}
