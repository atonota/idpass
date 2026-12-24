// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "Idpass",
    platforms: [.iOS("17.4")],
    products: [.library(name: "Idpass", targets: ["Idpass"])],
    dependencies: [
        .package(url: "https://github.com/openid/AppAuth-iOS.git", from: "3.1.0"),
    ],
    targets: [
        .target(
            name: "Idpass",
            dependencies: [
                .product(name: "AppAuth", package: "AppAuth-iOS", condition: .when(platforms: [.iOS])),
            ],
            path: ".",
            sources: ["login.swift"]
        ),
    ]
)
