import SwiftUI

@main
struct AzaelApp: App {
    @Environment(\.scenePhase) private var phase
    @State private var extraTime = UIBackgroundTaskIdentifier.invalid

    init() { Core.start() }

    var body: some Scene {
        WindowGroup {
            ZStack {
                Color("Background").ignoresSafeArea()
                WebView().ignoresSafeArea()
                if phase != .active { // no balances in the app switcher
                    Color("Background").ignoresSafeArea()
                }
            }
            .preferredColorScheme(.dark)
            .onChange(of: phase) { phase in
                if phase == .background { leave() } else if phase == .active { comeBack() }
            }
        }
    }

    /// An Azael talks to one app at a time. A short look elsewhere, to copy an address, keeps the connection.
    /// After that it is free for the Windows app. A payment that was just approved still gets sent.
    private func leave() {
        guard extraTime == .invalid else { return }
        AzaelLeave(0)
        let task = UIApplication.shared.beginBackgroundTask { letGo() }
        extraTime = task
        guard task != .invalid else { return AzaelLeave(1) }
        DispatchQueue.main.asyncAfter(deadline: .now() + 25) {
            if extraTime == task, !Core.busy { letGo() } // when busy, iOS says when time is up
        }
    }

    private func letGo() {
        AzaelLeave(1)
        endExtraTime()
    }

    private func comeBack() {
        AzaelReturn()
        endExtraTime()
    }

    private func endExtraTime() {
        guard extraTime != .invalid else { return }
        UIApplication.shared.endBackgroundTask(extraTime)
        extraTime = .invalid
    }
}
