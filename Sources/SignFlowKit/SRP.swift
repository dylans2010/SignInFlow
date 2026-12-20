//
//  SRP.swift
//  SignFlowKit
//
//  Apple's SRP-6a exchange for GrandSlam authentication, in pure Swift:
//  RFC 5054 2048-bit group, SHA-256, with the password stretched through
//  PBKDF2 (Apple's `s2k` / `s2k_fo` password protocols) and no account name
//  in `x`, as Apple's corecrypto derives it.
//
//  The maths follows the protocol as implemented by AltSign, SideSign and
//  isideload: x = H(salt | H(":" | PBKDF2(H(password) or hex(H(password)))))
//  k = H(N | g), u = H(A | B), S = (B - k * g^x)^(a + u * x) mod N,
//  K = H(S), M1 = H(H(N) ^ H(g) | H(account) | salt | A | B | K),
//  M2 = H(A | M1 | K).
//

import Foundation
import CryptoKit
import CommonCrypto
import Security

// MARK: - Big integer

/// An unsigned, arbitrary precision integer, stored as little-endian 32-bit
/// limbs. Only the operations the SRP exchange needs are implemented.
struct SRPBigInt: Comparable, Hashable {
	/// Little-endian limbs with no trailing (high) zero limbs. Zero is `[]`.
	private(set) var limbs: [UInt32]

	init() {
		limbs = []
	}

	init(limbs: [UInt32]) {
		self.limbs = limbs
		normalize()
	}

	init(_ value: UInt64) {
		var value = value
		limbs = []
		while value > 0 {
			limbs.append(UInt32(truncatingIfNeeded: value))
			value >>= 32
		}
	}

	/// Parses a hexadecimal string. Spaces and newlines are ignored.
	init(hex: String) {
		var digits = hex.filter { !$0.isWhitespace }
		if digits.count % 2 == 1 {
			digits = "0" + digits
		}
		var data: [UInt8] = []
		data.reserveCapacity(digits.count / 2)
		var index = digits.startIndex
		while index < digits.endIndex {
			let next = digits.index(index, offsetBy: 2)
			let byte = UInt8(digits[index..<next], radix: 16) ?? 0
			data.append(byte)
			index = next
		}
		self.init(bytes: data)
	}

	/// Big-endian bytes. Leading zero bytes are ignored.
	init(bytes: [UInt8]) {
		var start = 0
		while start < bytes.count && bytes[start] == 0 {
			start += 1
		}
		let significant = Array(bytes[start...])
		var result: [UInt32] = []
		var index = significant.count
		while index > 0 {
			let lower = max(0, index - 4)
			var value: UInt32 = 0
			for byte in significant[lower..<index] {
				value = (value << 8) | UInt32(byte)
			}
			result.append(value)
			index = lower
		}
		limbs = result
		normalize()
	}

	/// `count` random bytes from the system random number generator.
	init(randomBytes count: Int) {
		var bytes = [UInt8](repeating: 0, count: count)
		if SecRandomCopyBytes(kSecRandomDefault, count, &bytes) != errSecSuccess {
			for index in 0..<count {
				bytes[index] = UInt8.random(in: 0...UInt8.max)
			}
		}
		self.init(bytes: bytes)
	}

	// MARK: Conversions

	/// Big-endian bytes with no leading zero bytes. Zero is `[0]`.
	var bytes: [UInt8] {
		guard !limbs.isEmpty else { return [0] }
		var out: [UInt8] = []
		out.reserveCapacity(limbs.count * 4)
		for limb in limbs.reversed() {
			out.append(UInt8(truncatingIfNeeded: limb >> 24))
			out.append(UInt8(truncatingIfNeeded: limb >> 16))
			out.append(UInt8(truncatingIfNeeded: limb >> 8))
			out.append(UInt8(truncatingIfNeeded: limb))
		}
		while out.count > 1 && out.first == 0 {
			out.removeFirst()
		}
		return out
	}

	/// Big-endian bytes left-padded with zeros to `count` bytes. Returns the
	/// unpadded bytes if the value does not fit.
	func padded(to count: Int) -> [UInt8] {
		let raw = bytes
		if raw.count >= count { return raw }
		return [UInt8](repeating: 0, count: count - raw.count) + raw
	}

	var isZero: Bool { limbs.isEmpty }

	var bitLength: Int {
		guard let top = limbs.last else { return 0 }
		return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
	}

	/// The bit at `index`, counted from the least significant bit.
	func bit(at index: Int) -> Bool {
		let limbIndex = index / 32
		guard limbIndex >= 0, limbIndex < limbs.count else { return false }
		return (limbs[limbIndex] >> UInt32(index % 32)) & 1 == 1
	}

	// MARK: Comparison

	static func < (lhs: SRPBigInt, rhs: SRPBigInt) -> Bool {
		if lhs.limbs.count != rhs.limbs.count {
			return lhs.limbs.count < rhs.limbs.count
		}
		for index in stride(from: lhs.limbs.count - 1, through: 0, by: -1) {
			if lhs.limbs[index] != rhs.limbs[index] {
				return lhs.limbs[index] < rhs.limbs[index]
			}
		}
		return false
	}

	// MARK: Arithmetic

	static func + (lhs: SRPBigInt, rhs: SRPBigInt) -> SRPBigInt {
		let count = max(lhs.limbs.count, rhs.limbs.count)
		var result = [UInt32](repeating: 0, count: count + 1)
		var carry: UInt64 = 0
		for index in 0..<count {
			let left = index < lhs.limbs.count ? UInt64(lhs.limbs[index]) : 0
			let right = index < rhs.limbs.count ? UInt64(rhs.limbs[index]) : 0
			let sum = left + right + carry
			result[index] = UInt32(truncatingIfNeeded: sum)
			carry = sum >> 32
		}
		result[count] = UInt32(truncatingIfNeeded: carry)
		return SRPBigInt(limbs: result)
	}

	/// Subtraction. The result is clamped at zero when `lhs < rhs`.
	static func - (lhs: SRPBigInt, rhs: SRPBigInt) -> SRPBigInt {
		guard lhs >= rhs else { return SRPBigInt() }
		var result = [UInt32](repeating: 0, count: lhs.limbs.count)
		var borrow: Int64 = 0
		for index in 0..<lhs.limbs.count {
			let left = Int64(lhs.limbs[index])
			let right = index < rhs.limbs.count ? Int64(rhs.limbs[index]) : 0
			var difference = left - right - borrow
			if difference < 0 {
				difference += Int64(1) << 32
				borrow = 1
			} else {
				borrow = 0
			}
			result[index] = UInt32(truncatingIfNeeded: difference)
		}
		return SRPBigInt(limbs: result)
	}

	static func * (lhs: SRPBigInt, rhs: SRPBigInt) -> SRPBigInt {
		guard !lhs.isZero, !rhs.isZero else { return SRPBigInt() }
		var result = [UInt32](repeating: 0, count: lhs.limbs.count + rhs.limbs.count + 1)
		for index in 0..<lhs.limbs.count {
			let left = UInt64(lhs.limbs[index])
			if left == 0 { continue }
			var carry: UInt64 = 0
			for other in 0..<rhs.limbs.count {
				let position = index + other
				let sum = UInt64(result[position]) + left * UInt64(rhs.limbs[other]) + carry
				result[position] = UInt32(truncatingIfNeeded: sum)
				carry = sum >> 32
			}
			var position = index + rhs.limbs.count
			while carry > 0 {
				let sum = UInt64(result[position]) + carry
				result[position] = UInt32(truncatingIfNeeded: sum)
				carry = sum >> 32
				position += 1
			}
		}
		return SRPBigInt(limbs: result)
	}

	/// Remainder by binary long division. This is slow and only used for
	/// small set-up values; the modular exponentiation below uses Montgomery
	/// multiplication instead.
	static func % (lhs: SRPBigInt, rhs: SRPBigInt) -> SRPBigInt {
		precondition(!rhs.isZero, "Division by zero")
		if lhs < rhs { return lhs }
		var remainder = lhs
		let divisorBits = rhs.bitLength
		var shift = remainder.bitLength - divisorBits
		while shift >= 0 {
			let shifted = rhs.shiftedLeft(by: shift)
			if remainder >= shifted {
				remainder = remainder - shifted
			}
			shift -= 1
		}
		return remainder
	}

	private func shiftedLeft(by amount: Int) -> SRPBigInt {
		guard amount > 0, !isZero else { return self }
		let limbShift = amount / 32
		let bitShift = amount % 32
		var result = [UInt32](repeating: 0, count: limbs.count + limbShift + 1)
		if bitShift == 0 {
			for (index, limb) in limbs.enumerated() {
				result[index + limbShift] = limb
			}
		} else {
			var carry: UInt32 = 0
			for (index, limb) in limbs.enumerated() {
				result[index + limbShift] = (limb << UInt32(bitShift)) | carry
				carry = limb >> UInt32(32 - bitShift)
			}
			result[limbs.count + limbShift] = carry
		}
		return SRPBigInt(limbs: result)
	}

	// MARK: Modular exponentiation

	/// `self ^ exponent mod modulus`, by Montgomery multiplication for an odd
	/// modulus (the SRP group's prime), and square-and-multiply otherwise.
	func power(_ exponent: SRPBigInt, modulus: SRPBigInt) -> SRPBigInt {
		guard modulus > SRPBigInt(1) else { return SRPBigInt() }
		if modulus.limbs[0] & 1 == 1, let montgomery = Montgomery(modulus: modulus) {
			return montgomery.power(base: self % modulus, exponent: exponent)
		}

		var result = SRPBigInt(1)
		var base = self % modulus
		if exponent.isZero { return result }
		for index in stride(from: exponent.bitLength - 1, through: 0, by: -1) {
			result = (result * result) % modulus
			if exponent.bit(at: index) {
				base = base % modulus
				result = (result * base) % modulus
			}
		}
		return result
	}

	// MARK: Internals

	private mutating func normalize() {
		while let last = limbs.last, last == 0 {
			limbs.removeLast()
		}
	}

	/// Montgomery arithmetic for an odd modulus, with R = 2^(32 * limb count).
	private struct Montgomery {
		let modulusLimbs: [UInt32]
		let limbCount: Int
		/// `-N^-1 mod 2^32`.
		let inverse: UInt32
		/// `R^2 mod N`, in `limbCount` limbs.
		let rSquared: [UInt32]

		init?(modulus: SRPBigInt) {
			guard let lowest = modulus.limbs.first, lowest & 1 == 1 else { return nil }
			modulusLimbs = modulus.limbs
			limbCount = modulus.limbs.count

			// Newton iteration for the inverse mod 2^32, then negate it.
			var guess = lowest
			for _ in 0..<5 {
				guess = guess &* (2 &- lowest &* guess)
			}
			inverse = 0 &- guess

			// R^2 mod N: start at 1 and double 2 * 32 * limbCount times.
			var value = SRPBigInt(1)
			for _ in 0..<(2 * 32 * modulus.limbs.count) {
				value = value + value
				if value >= modulus {
					value = value - modulus
				}
			}
			rSquared = Self.fixed(value, count: modulus.limbs.count)
		}

		func power(base: SRPBigInt, exponent: SRPBigInt) -> SRPBigInt {
			// 1 and the base in Montgomery form; a left-to-right square and
			// multiply over the exponent's bits.
			var value = multiply(Self.fixed(SRPBigInt(1), count: limbCount), rSquared)
			let poweredBase = multiply(Self.fixed(base, count: limbCount), rSquared)

			for index in stride(from: exponent.bitLength - 1, through: 0, by: -1) {
				value = multiply(value, value)
				if exponent.bit(at: index) {
					value = multiply(value, poweredBase)
				}
			}
			return fromMontgomery(value)
		}

		private func fromMontgomery(_ value: [UInt32]) -> SRPBigInt {
			var one = [UInt32](repeating: 0, count: limbCount)
			one[0] = 1
			return SRPBigInt(limbs: multiply(value, one))
		}

		/// Montgomery product of two `limbCount`-limb values.
		private func multiply(_ left: [UInt32], _ right: [UInt32]) -> [UInt32] {
			let length = limbCount
			var product = [UInt32](repeating: 0, count: 2 * length + 2)

			for index in 0..<length {
				let multiplier = UInt64(left[index])
				if multiplier == 0 { continue }
				var carry: UInt64 = 0
				for other in 0..<length {
					let position = index + other
					let sum = UInt64(product[position]) + multiplier * UInt64(right[other]) + carry
					product[position] = UInt32(truncatingIfNeeded: sum)
					carry = sum >> 32
				}
				var position = index + length
				while carry > 0 && position < product.count {
					let sum = UInt64(product[position]) + carry
					product[position] = UInt32(truncatingIfNeeded: sum)
					carry = sum >> 32
					position += 1
				}
			}

			for index in 0..<length {
				let factor = UInt64(product[index] &* inverse)
				if factor == 0 { continue }
				var carry: UInt64 = 0
				for other in 0..<length {
					let position = index + other
					let sum = UInt64(product[position]) + factor * UInt64(modulusLimbs[other]) + carry
					product[position] = UInt32(truncatingIfNeeded: sum)
					carry = sum >> 32
				}
				var position = index + length
				while carry > 0 && position < product.count {
					let sum = UInt64(product[position]) + carry
					product[position] = UInt32(truncatingIfNeeded: sum)
					carry = sum >> 32
					position += 1
				}
			}

			var result = Array(product[length..<(2 * length + 1)])
			var value = SRPBigInt(limbs: result)
			let modulus = SRPBigInt(limbs: modulusLimbs)
			if value >= modulus {
				value = value - modulus
			}
			result = Self.fixed(value, count: length)
			return result
		}

		static func fixed(_ value: SRPBigInt, count: Int) -> [UInt32] {
			var limbs = value.limbs
			if limbs.count > count {
				limbs = Array(limbs[0..<count])
			}
			if limbs.count < count {
				limbs += [UInt32](repeating: 0, count: count - limbs.count)
			}
			return limbs
		}
	}
}

// MARK: - SRP client

struct SRPProof {
	/// M1: the client's proof of the password, sent to Apple.
	let clientProof: Data
	/// M2: the proof Apple is expected to answer with.
	let serverProof: Data
	/// K = SHA-256(S), the session key.
	let sessionKey: Data
}

/// One side of one SRP exchange. Make a new client for each sign-in attempt;
/// the private ephemeral may only be used once.
final class SRPClient {
	/// RFC 5054 Appendix A, 2048-bit group.
	private static let modulus = SRPBigInt(hex: """
		AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050
		A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50
		E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8
		55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B
		CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748
		544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6
		AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6
		94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73
		""")

	private static let generator = SRPBigInt(2)
	private static let paddedLength = 256

	private let username: String
	private let password: String
	private let privateEphemeral: SRPBigInt
	private var hasProven = false

	/// A, the public ephemeral, padded to 256 bytes.
	let publicKey: Data

	init(username: String, password: String) {
		self.username = username
		self.password = password

		let modulus = Self.modulus
		var secret = SRPBigInt(randomBytes: 32) % modulus
		while secret <= SRPBigInt(1) || secret >= modulus - SRPBigInt(1) {
			secret = SRPBigInt(randomBytes: 32) % modulus
		}
		privateEphemeral = secret

		let publicValue = Self.generator.power(secret, modulus: modulus)
		publicKey = Data(publicValue.padded(to: Self.paddedLength))
	}

	/// Computes M1, M2 and K from Apple's challenge.
	/// - Parameters:
	///   - salt: `s` from the sign-in response.
	///   - serverPublicKey: `B` from the sign-in response.
	///   - iterations: `i` from the sign-in response (the PBKDF2 round count).
	///   - srpProtocol: `sp` from the sign-in response: `"s2k"` or `"s2k_fo"`.
	///     `"s2k_fo"` feeds the lowercase hex of the password hash to PBKDF2.
	func proof(
		salt: Data,
		serverPublicKey: Data,
		iterations: Int,
		protocol srpProtocol: String = "s2k"
	) throws -> SRPProof {
		guard !hasProven else {
			throw AppleIDError.apple("This sign-in attempt was already answered.")
		}
		guard srpProtocol == "s2k" || srpProtocol == "s2k_fo" else {
			throw AppleIDError.apple("Apple asked for a password protocol this app does not support.")
		}
		guard (1...Self.paddedLength).contains(serverPublicKey.count) else {
			throw AppleIDError.apple("Apple sent an invalid sign-in challenge.")
		}

		let modulus = Self.modulus
		let generator = Self.generator
		let serverPublic = SRPBigInt(bytes: [UInt8](serverPublicKey))
		guard !serverPublic.isZero, serverPublic < modulus else {
			throw AppleIDError.apple("Apple sent an invalid sign-in challenge.")
		}

		let rounds = max(1, iterations)
		hasProven = true

		// x = H(salt | H(":" | PBKDF2(H(password) or hex(H(password)))))
		let derived = Self.derivePassword(
			password: password,
			salt: salt,
			iterations: rounds,
			usesHex: srpProtocol == "s2k_fo"
		)
		let inner = Self.hash(Data([0x3A]) + derived)
		let x = SRPBigInt(bytes: [UInt8](Self.hash(salt + inner)))

		let clientPublic = SRPBigInt(bytes: [UInt8](publicKey))

		// k = H(N | g), with both padded to the group's size.
		let k = SRPBigInt(bytes: [UInt8](Self.hash(
			Data(modulus.padded(to: Self.paddedLength)) + Data(generator.padded(to: Self.paddedLength))
		)))

		// u = H(A | B), padded.
		let u = SRPBigInt(bytes: [UInt8](Self.hash(
			Data(clientPublic.padded(to: Self.paddedLength)) + Data(serverPublic.padded(to: Self.paddedLength))
		)))
		guard !u.isZero else {
			throw AppleIDError.apple("Apple sent an invalid sign-in challenge.")
		}

		// S = (B - k * g^x)^(a + u * x) mod N
		let gx = generator.power(x, modulus: modulus)
		let kgx = (k * gx) % modulus
		let base = (serverPublic + modulus - kgx) % modulus
		guard !base.isZero else {
			throw AppleIDError.apple("Apple sent an invalid sign-in challenge.")
		}
		let exponent = privateEphemeral + u * x
		let secret = base.power(exponent, modulus: modulus)

		// K = H(S), hashed in its big-endian bytes.
		let sessionKey = Self.hash(Data(secret.bytes))

		// M1 = H(H(N) ^ H(g) | H(account) | salt | A | B | K)
		let hashN = Self.hash(Data(modulus.padded(to: Self.paddedLength)))
		let hashG = Self.hash(Data(generator.padded(to: Self.paddedLength)))
		var groupHash = Data(hashN)
		for index in 0..<min(hashN.count, hashG.count) {
			groupHash[index] = hashN[index] ^ hashG[index]
		}

		let accountHash = Self.hash(Data(username.utf8))
		let clientProof = Self.hash(
			groupHash
				+ accountHash
				+ salt
				+ Data(clientPublic.bytes)
				+ Data(serverPublic.bytes)
				+ sessionKey
		)

		// M2 = H(A | M1 | K)
		let serverProof = Self.hash(
			Data(clientPublic.bytes) + clientProof + sessionKey
		)

		return SRPProof(
			clientProof: clientProof,
			serverProof: serverProof,
			sessionKey: sessionKey
		)
	}

	// MARK: Helpers

	private static func hash(_ data: Data) -> Data {
		Data(SHA256.hash(data: data))
	}

	/// The password as Apple's `s2k` protocols want it: SHA-256 of the
	/// password, then PBKDF2-HMAC-SHA256 with the server's salt and round
	/// count. `s2k_fo` feeds the lowercase hex of the hash in as ASCII.
	private static func derivePassword(
		password: String,
		salt: Data,
		iterations: Int,
		usesHex: Bool
	) -> Data {
		let hashed = Data(SHA256.hash(data: Data(password.utf8)))
		let input: Data
		if usesHex {
			input = Data(hashed.map { String(format: "%02x", $0) }.joined().utf8)
		} else {
			input = hashed
		}

		var output = [UInt8](repeating: 0, count: 32)
		let status = input.withUnsafeBytes { inputBytes in
			salt.withUnsafeBytes { saltBytes in
				CCKeyDerivationPBKDF(
					CCPBKDFAlgorithm(kCCPBKDF2),
					inputBytes.bindMemory(to: Int8.self).baseAddress,
					input.count,
					saltBytes.bindMemory(to: UInt8.self).baseAddress,
					salt.count,
					CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
					UInt32(iterations),
					&output,
					output.count
				)
			}
		}
		guard status == kCCSuccess else {
			return hashed
		}
		return Data(output)
	}
}
