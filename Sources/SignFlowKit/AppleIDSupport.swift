//
//  AppleIDSupport.swift
//  SignFlowKit
//
//  Shared pieces of the Apple ID signing stack: errors, the anisette headers
//  Apple's authentication endpoints expect, plist helpers and a small HTTP
//  client. The layers above (SRP, anisette, authentication, developer
//  services) all build on this file.
//

import Foundation

// MARK: - Errors

public enum AppleIDError: LocalizedError, Sendable {
	case notSignedIn
	case cancelled
	case invalidCredentials(String?)
	case twoFactorRequired
	case network(String)
	case anisette(String)
	case apple(String)
	case developer(String)
	case certificate(String)
	case keychain(String)

	public var errorDescription: String? {
		switch self {
		case .notSignedIn:
			return "Sign in with your Apple ID first."
		case .cancelled:
			return "The sign-in was cancelled."
		case .invalidCredentials(let message):
			return message ?? "Your Apple ID email or password is not correct."
		case .twoFactorRequired:
			return "Apple needs the two-factor code for this Apple ID."
		case .network(let message):
			return message
		case .anisette(let message):
			return message
		case .apple(let message):
			return message
		case .developer(let message):
			return message
		case .certificate(let message):
			return message
		case .keychain(let message):
			return message
		}
	}
}

// MARK: - Anisette headers

/// The device attestation headers Apple's endpoints require. One is made for
/// every request, since the one-time password changes each time.
struct AnisetteHeaders {
	var machineID: String
	var oneTimePassword: String
	var routingInfo: String
	var deviceUniqueIdentifier: String
	var localUserID: String
	var machineSerialNumber: String
	var clientInfo: String
	var userAgent: String
	var identityToken: String?

	func apply(to request: inout URLRequest) {
		request.setValue(oneTimePassword, forHTTPHeaderField: "X-Apple-I-MD")
		request.setValue(machineID, forHTTPHeaderField: "X-Apple-I-MD-M")
		request.setValue(routingInfo, forHTTPHeaderField: "X-Apple-I-MD-RINFO")
		request.setValue(localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU")
		request.setValue(machineSerialNumber, forHTTPHeaderField: "X-Apple-I-SRL-NO")
		request.setValue(deviceUniqueIdentifier, forHTTPHeaderField: "X-Mme-Device-Id")
		request.setValue(clientInfo, forHTTPHeaderField: "X-Mme-Client-Info")
		request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
		request.setValue(Self.clientTime(), forHTTPHeaderField: "X-Apple-I-Client-Time")
		request.setValue("UTC", forHTTPHeaderField: "X-Apple-I-TimeZone")
		request.setValue("en_US", forHTTPHeaderField: "X-Apple-Locale")
		request.setValue("0", forHTTPHeaderField: "X-Apple-I-SRL-NO")
		if let identityToken {
			request.setValue(identityToken, forHTTPHeaderField: "X-Apple-Identity-Token")
		}
	}

	/// The date as Apple's clients write it, e.g. `2026-12-20T09:41:00Z`.
	static func clientTime(_ date: Date = Date()) -> String {
		let formatter = DateFormatter()
		formatter.locale = Locale(identifier: "en_US_POSIX")
		formatter.timeZone = TimeZone(identifier: "UTC")
		formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
		return formatter.string(from: date)
	}
}

// MARK: - Client info

/// What the sign-in tells Apple the device is. Apple refuses some clients
/// outright: since 2026-11-20 an OS spelled `macOS` gets an HTTP 503, so a
/// current Mac is reported with the `Mac OS X` spelling its own frameworks
/// use, and anisette that names a stock or Android client is reported as a
/// Windows PC instead.
enum AppleIDClientInfo {
	static let mac = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
	static let macUserAgent = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"

	static let windows = "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>"
	static let windowsUserAgent = "akd/1.0 CFNetwork/808.1.4"

	private static let stockClients = [
		"<MacBookPro13,2> <macOS;13.1;22C65>",
		"<MacBookPro15,1> <Mac OS X;10.15.2;19C57>"
	]

	/// The client info and user agent to use for what an anisette server says
	/// it is used to making data for.
	static func resolved(clientInfo: String, userAgent: String) -> (clientInfo: String, userAgent: String) {
		let client = clientInfo.trimmingCharacters(in: .whitespacesAndNewlines)
		let agent = userAgent.trimmingCharacters(in: .whitespacesAndNewlines)

		if client.isEmpty || isAndroid(client) {
			return (windows, windowsUserAgent)
		}

		if let version = macVersion(of: client), version < (10, 13) {
			return (mac, macUserAgent)
		}

		return (client, agent.isEmpty ? macUserAgent : agent)
	}

	/// Whether the client info names Apple's Android ADI library, whose
	/// anisette Apple no longer accepts for a sign-in.
	static func isAndroid(_ clientInfo: String) -> Bool {
		let client = clientInfo.trimmingCharacters(in: .whitespacesAndNewlines)
		if client.contains("<Android;") { return true }
		return stockClients.contains { client.hasPrefix($0) }
	}

	private static func macVersion(of client: String) -> (Int, Int)? {
		guard let marker = ["<macOS;", "<Mac OS X;"].compactMap({ client.range(of: $0) }).first else {
			return nil
		}
		let rest = client[marker.upperBound...]
		let version = rest.split(whereSeparator: { $0 == ";" || $0 == ">" }).first.map(String.init) ?? ""
		let parts = version.split(separator: ".").map { Int($0) }
		guard let major = parts.first ?? nil else { return nil }
		let minor = parts.count > 1 ? (parts[1] ?? 0) : 0
		return (major, minor)
	}
}

// MARK: - Plists

enum AppleIDPlist {
	static func data(_ object: [String: Any]) throws -> Data {
		do {
			return try PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)
		} catch {
			throw AppleIDError.apple("Unable to build the request for Apple.")
		}
	}

	static func object(from data: Data) throws -> [String: Any] {
		guard let object = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
			  let dictionary = object as? [String: Any] else {
			throw AppleIDError.apple("Apple sent an answer that could not be read.")
		}
		return dictionary
	}

	/// Reads a `Status`/`Error` style answer and throws Apple's own message.
	static func checkStatus(_ response: [String: Any]) throws {
		let nested = (response["Response"] as? [String: Any])?["Status"] as? [String: Any]
		if let status = (response["Status"] as? [String: Any]) ?? nested {
			let code = (status["ec"] as? Int) ?? Int((status["ec"] as? String) ?? "0") ?? 0
			guard code != 0 else { return }
			let message = status["em"] as? String ?? "Apple refused the request (error \(code))."
			throw AppleIDError.apple(message)
		}

		if let code = response["errorCode"] as? Int, code != 0 {
			let message = response["errorMessage"] as? String ?? "Apple refused the request (error \(code))."
			throw AppleIDError.apple(message)
		}
	}
}

// MARK: - HTTP

enum AppleIDHTTP {
	/// A connection per request, as Xcode does: GrandSlam has answered reused
	/// connections with 5xx.
	private static var session: URLSession {
		let configuration = URLSessionConfiguration.ephemeral
		configuration.httpMaximumConnectionsPerHost = 1
		configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
		configuration.httpShouldSetCookies = false
		return URLSession(configuration: configuration)
	}

	static func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
		var request = request
		if request.timeoutInterval <= 0 {
			request.timeoutInterval = 30
		}

		var attempt = 0
		while true {
			attempt += 1
			do {
				let (data, response) = try await session.data(for: request)
				guard let http = response as? HTTPURLResponse else {
					throw AppleIDError.network("Apple did not answer.")
				}

				if http.statusCode >= 500, attempt < 3 {
					try? await Task.sleep(nanoseconds: 1_000_000_000)
					continue
				}

				if http.statusCode == 429, attempt < 3 {
					try? await Task.sleep(nanoseconds: UInt64(attempt) * 2_000_000_000)
					continue
				}

				return (data, http)
			} catch let error as AppleIDError {
				throw error
			} catch {
				if attempt < 2 {
					try? await Task.sleep(nanoseconds: 1_000_000_000)
					continue
				}
				throw AppleIDError.network(error.localizedDescription)
			}
		}
	}

	static func plist(for request: URLRequest) async throws -> [String: Any] {
		let (data, http) = try await data(for: request)
		guard (200..<300).contains(http.statusCode) else {
			throw AppleIDError.apple("Apple answered HTTP \(http.statusCode).")
		}
		return try AppleIDPlist.object(from: data)
	}

	static func json(for request: URLRequest) async throws -> [String: Any] {
		let (data, http) = try await data(for: request)
		guard (200..<300).contains(http.statusCode) else {
			throw AppleIDError.apple("Apple answered HTTP \(http.statusCode).")
		}
		guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
			throw AppleIDError.apple("Apple sent an answer that could not be read.")
		}
		return object
	}

	static func post(_ url: URL, body: Data, contentType: String, headers: [String: String]) -> URLRequest {
		var request = URLRequest(url: url)
		request.httpMethod = "POST"
		request.httpBody = body
		request.setValue(contentType, forHTTPHeaderField: "Content-Type")
		request.setValue(contentType, forHTTPHeaderField: "Accept")
		for (key, value) in headers {
			request.setValue(value, forHTTPHeaderField: key)
		}
		return request
	}
}
