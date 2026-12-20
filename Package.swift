// swift-tools-version: 5.9
//
//  Package.swift
//  SignFlowKit
//
//  Apple ID sign-in with email, password and one-time code (OTC).
//  Includes a UIKit view controller (iOS) and an AppKit view (macOS).
//

import PackageDescription

let package = Package(
	name: "SignFlowKit",
	platforms: [
		.iOS(.v16),
		.macOS(.v13)
	],
	products: [
		.library(
			name: "SignFlowKit",
			targets: ["SignFlowKit"]
		)
	],
	targets: [
		.target(
			name: "SignFlowKit",
			path: "Sources/SignFlowKit"
		)
	],
	swiftLanguageVersions: [.v5]
)
