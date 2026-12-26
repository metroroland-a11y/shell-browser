import SwiftUI

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        TabView(selection: $model.selectedTab) {
            TunnelsView()
                .tabItem { Label("Tunnel", systemImage: "point.3.connected.trianglepath.dotted") }
                .tag(AppTab.tunnels)

            BrowserTabView()
                .tabItem { Label("瀏覽器", systemImage: "globe") }
                .tag(AppTab.browser)
        }
        .sheet(item: $model.pendingHostKey) { pending in
            HostKeyPromptView(pending: pending)
                .environmentObject(model)
        }
        .sheet(item: $model.importedKey) { item in
            TunnelEditorView(profile: nil, prefilledPrivateKey: item.pem)
                .environmentObject(model)
        }
        .onOpenURL { url in
            model.handleIncomingURL(url)
        }
        .alert("錯誤", isPresented: errorPresentedBinding) {
            Button("好", role: .cancel) { model.lastError = nil }
        } message: {
            Text(model.lastError ?? "")
        }
    }

    private var errorPresentedBinding: Binding<Bool> {
        Binding(
            get: { model.lastError != nil },
            set: { newValue in
                if !newValue { model.lastError = nil }
            }
        )
    }
}
