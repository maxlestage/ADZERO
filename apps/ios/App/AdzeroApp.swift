import SwiftUI

@main
struct AdzeroApp: App {
    @StateObject private var protection = Protection()
    @StateObject private var model = EngineModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(protection)
                .environmentObject(model)
        }
    }
}
