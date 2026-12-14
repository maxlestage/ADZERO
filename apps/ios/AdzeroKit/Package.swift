// swift-tools-version:5.9
// La logique de l'application iOS qui ne dépend ni d'UIKit ni de
// NetworkExtension : testée seule (`swift test`, sur macOS).
import PackageDescription

let package = Package(
    name: "AdzeroKit",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "AdzeroKit", targets: ["AdzeroKit"])],
    targets: [
        .target(name: "CResolv", linkerSettings: [.linkedLibrary("resolv")]),
        .target(name: "AdzeroKit", dependencies: ["CResolv"]),
        .testTarget(name: "AdzeroKitTests", dependencies: ["AdzeroKit"]),
    ]
)
