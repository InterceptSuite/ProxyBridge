import SwiftUI

struct ProxySettingsView: View {
    @ObservedObject var viewModel: ProxyBridgeViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var showAddProxy = false
    @State private var showAddChain = false
    @State private var editingConfig: ProxyBridgeViewModel.ProxyConfig?
    @State private var deletingConfig: ProxyBridgeViewModel.ProxyConfig?
    @State private var checkingConfig: ProxyBridgeViewModel.ProxyConfig?
    @State private var impact: (rules: Int, deletedChains: Int, shortenedChains: Int) = (0, 0, 0)

    var body: some View {
        VStack(spacing: 0) {
            headerView
            Divider()
            listContent
            Divider()
            footerButtons
        }
        .frame(minWidth: 880, idealWidth: 880, maxWidth: .infinity, minHeight: 440, idealHeight: 480, maxHeight: .infinity)
        .alert("Delete Proxy?", isPresented: Binding(
            get: { deletingConfig != nil },
            set: { if !$0 { deletingConfig = nil } }
        )) {
            Button("Delete", role: .destructive) {
                if let c = deletingConfig { viewModel.removeProxyConfig(c) }
                deletingConfig = nil
            }
            Button("Cancel", role: .cancel) { deletingConfig = nil }
        } message: {
            if impact.rules > 0 || impact.deletedChains > 0 {
                Text(verbatim: removalMessage)
            } else if deletingConfig?.id == viewModel.effectiveDefaultProxy?.id, viewModel.proxyConfigs.count > 1 {
                Text("This is the default proxy. The next proxy in the list becomes the default.")
            } else {
                Text("This proxy will be permanently removed.")
            }
        }
        .sheet(isPresented: $showAddProxy) {
            ProxyConfigEditorView(viewModel: viewModel, existing: nil)
        }
        .sheet(isPresented: $showAddChain) {
            ProxyChainEditorView(viewModel: viewModel, existing: nil)
        }
        .sheet(item: $editingConfig) { config in
            if config.isChain {
                ProxyChainEditorView(viewModel: viewModel, existing: config)
            } else {
                ProxyConfigEditorView(viewModel: viewModel, existing: config)
            }
        }
        .sheet(item: $checkingConfig) { config in
            ProxyCheckerView(config: config)
        }
    }

    private var headerView: some View {
        HStack {
            Image(systemName: "network")
                .font(.title2)
                .foregroundColor(.accentColor)
            Text("Proxy Settings")
                .font(.title2)
                .fontWeight(.semibold)
            Spacer()
            Button(action: { showAddChain = true }) {
                HStack(spacing: 4) {
                    Image(systemName: "link")
                    Text("Add Chain")
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 7)
            }
            .disabled(viewModel.ordinaryProxies.count < ProxyChain.minHops)
            .help("Send traffic through several proxies in a row")
            Button(action: { showAddProxy = true }) {
                HStack(spacing: 4) {
                    Image(systemName: "plus")
                    Text("Add")
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 7)
            }
            .buttonStyle(.borderedProminent)
        }
        .padding()
        .background(Color(NSColor.controlBackgroundColor))
    }

    @ViewBuilder
    private var listContent: some View {
        if viewModel.proxyConfigs.isEmpty {
            Spacer()
            VStack(spacing: 12) {
                Image(systemName: "network.slash")
                    .font(.system(size: 48))
                    .foregroundColor(.gray)
                Text("No proxy servers configured")
                    .font(.title3)
                    .foregroundColor(.gray)
                Text("Click 'Add' to configure your first proxy server")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
            }
            Spacer()
        } else {
            Table(viewModel.proxyConfigs) {
                TableColumn("Name") { config in
                    Text(config.name.isEmpty ? "=" : config.name)
                        .foregroundColor(config.name.isEmpty ? .secondary : .primary)
                }
                .width(140)

                TableColumn("Default") { config in
                    // the proxy that rules set to "Default" use. clicking another one moves it
                    let isDefault = viewModel.effectiveDefaultProxy?.id == config.id
                    Button(action: { viewModel.setDefaultProxy(config.id) }) {
                        Image(systemName: isDefault ? "star.fill" : "star")
                            .foregroundColor(isDefault ? .yellow : .secondary)
                    }
                    .buttonStyle(.borderless)
                    .help(isDefault ? "This is the default proxy" : "Make this the default proxy")
                }
                .width(54)

                TableColumn("Type") { config in
                    Text(config.type.uppercased())
                        .foregroundColor(typeColor(config.type))
                        .fontWeight(.semibold)
                }
                .width(70)

                TableColumn("Server") { config in
                    // build the string first, interpolating an Int into a Text
                    // literal would add a locale grouping separator (1,080)
                    Text(verbatim: config.isChain ? chainServers(config) : "\(config.host):\(String(config.port))")
                        .fontDesign(.monospaced)
                }
                .width(min: 180, ideal: 220, max: .infinity)

                TableColumn("Auth") { config in
                    if config.username != nil {
                        Image(systemName: "lock.fill").foregroundColor(.secondary)
                    } else {
                        Text("-").foregroundColor(.secondary)
                    }
                }
                .width(40)

                TableColumn("Test") { config in
                    if config.isChain {
                        Text("-").foregroundColor(.secondary)
                    } else {
                        Button(action: { checkingConfig = config }) {
                            Label("Test", systemImage: "bolt.horizontal")
                        }
                        .buttonStyle(.borderless)
                    }
                }
                .width(min: 60, ideal: 80)

                TableColumn("") { config in
                    HStack(spacing: 12) {
                        Button(action: { editingConfig = config }) {
                            Image(systemName: "pencil")
                        }
                        .buttonStyle(.borderless)
                        .foregroundColor(.blue)
                        .help("Edit")

                        Button(action: { confirmDelete(config) }) {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                        .foregroundColor(.red)
                        .help("Delete")
                    }
                }
                .width(60)
            }
            .padding()
        }
    }

    private var footerButtons: some View {
        HStack {
            Spacer()
            Button("Done") { dismiss() }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
        }
        .padding()
        .background(Color(NSColor.controlBackgroundColor))
    }

    private func confirmDelete(_ config: ProxyBridgeViewModel.ProxyConfig) {
        impact = viewModel.removalImpact(of: config)
        deletingConfig = config
    }

    // says everything the deletion does, including the chains it takes down with it
    private var removalMessage: String {
        var parts: [String] = []
        if impact.deletedChains > 0 {
            parts.append("\(impact.deletedChains) chain\(impact.deletedChains == 1 ? " has" : "s have") fewer than \(ProxyChain.minHops) proxies left and will be deleted")
        }
        if impact.shortenedChains > 0 {
            parts.append("\(impact.shortenedChains) other chain\(impact.shortenedChains == 1 ? " loses" : "s lose") this proxy")
        }
        if impact.rules > 0 {
            parts.append("\(impact.rules) rule\(impact.rules == 1 ? "" : "s") that use\(impact.rules == 1 ? "s" : "") this proxy or those chains will be set to Direct, so that traffic stops going through a proxy")
        }
        return parts.joined(separator: ". ") + "."
    }

    // the servers of a chain in order, e.g. 10.0.0.2:1080 > proxy.example.com:8080
    private func chainServers(_ chain: ProxyBridgeViewModel.ProxyConfig) -> String {
        let hops = ProxyChain.hops(of: chain, in: viewModel.proxyConfigs)
        return hops?.map { "\($0.host):\(String($0.port))" }.joined(separator: " > ") ?? "broken chain"
    }

    private func typeColor(_ type: String) -> Color {
        switch type.lowercased() {
        case "socks5": return .cyan
        case ProxyChain.type: return .purple
        default: return .orange
        }
    }
}

struct ProxyConfigEditorView: View {
    @ObservedObject var viewModel: ProxyBridgeViewModel
    var existing: ProxyBridgeViewModel.ProxyConfig?
    @Environment(\.dismiss) private var dismiss

    @State private var configName = ""
    @State private var proxyType = "socks5"
    @State private var proxyHost = ""
    @State private var proxyPort = ""
    @State private var username = ""
    @State private var password = ""
    @State private var sendDomain = true
    @State private var validationError = ""
    @State private var pasteError = ""

    private let proxyTypes = ["http", "socks5"]
    private var isSaveDisabled: Bool {
        proxyHost.isEmpty || proxyPort.isEmpty || !validationError.isEmpty
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "network")
                    .font(.title2)
                    .foregroundColor(.accentColor)
                Text(existing == nil ? "Add Proxy" : "Edit Proxy")
                    .font(.title2)
                    .fontWeight(.semibold)
                Spacer()
            }
            .padding()
            .background(Color(NSColor.controlBackgroundColor))

            Divider()

            Form {
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Paste a proxy URL").fontWeight(.medium)
                            Spacer()
                            PasteButton(payloadType: String.self) { texts in
                                if let text = texts.first { applyPasted(text) }
                            }
                        }
                        Text(pasteError.isEmpty ? "socks5://user:pass@host:1080, http://host:8080 or host:port" : pasteError)
                            .font(.caption)
                            .foregroundColor(pasteError.isEmpty ? .secondary : .red)
                    }
                    .padding(.vertical, 8)

                    formTextField(label: "Name", placeholder: "Optional, e.g. Home SOCKS", text: $configName)

                    VStack(alignment: .leading, spacing: 8) {
                        HStack { Text("Proxy Type").fontWeight(.medium); Text("*").foregroundColor(.red) }
                        Picker("Select proxy type", selection: $proxyType) {
                            ForEach(proxyTypes, id: \.self) { type in
                                Text(type.uppercased()).tag(type)
                            }
                        }
                        .pickerStyle(.menu)
                    }
                    .padding(.vertical, 8)

                    formTextField(label: "Proxy IP/Domain", placeholder: "127.0.0.1 or proxy.example.com", text: $proxyHost, required: true)
                        .onChange(of: proxyHost) { _ in validateInputs() }
                    formTextField(label: "Proxy Port", placeholder: "1080", text: $proxyPort, required: true)
                        .onChange(of: proxyPort) { _ in validateInputs() }
                    formTextField(label: "Username", placeholder: "Leave empty if no auth", text: $username)
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Password").fontWeight(.medium)
                        SecureField("Leave empty if no auth", text: $password)
                            .textFieldStyle(.roundedBorder)
                    }
                    .padding(.vertical, 8)

                    VStack(alignment: .leading, spacing: 4) {
                        Toggle("Let proxy resolve DNS (send hostname)", isOn: $sendDomain)
                        Text("On: the proxy gets the host name the app looked up. Off: it gets the IP address. Turn it off for a proxy that can't resolve the names your Mac can.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Text("Host names are only sent when Enable DNS is on in the Proxy menu.")
                            .font(.caption)
                            .foregroundColor(viewModel.isDNSEnabled ? .secondary : .orange)
                    }
                    .padding(.vertical, 8)

                    if !validationError.isEmpty {
                        HStack {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundColor(.red)
                            Text(validationError).font(.caption).foregroundColor(.red)
                        }
                        .padding(.top, 4)
                    }
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack(spacing: 12) {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") { save(); dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(isSaveDisabled)
            }
            .padding()
            .background(Color(NSColor.controlBackgroundColor))
        }
        .frame(width: 500, height: 680)
        .onAppear {
            if let e = existing {
                configName = e.name
                proxyType = e.type
                proxyHost = e.host
                proxyPort = String(e.port)
                username = e.username ?? ""
                password = e.password ?? ""
                sendDomain = e.sendDomain
            }
            validateInputs()
        }
    }

    @ViewBuilder
    private func formTextField(label: String, placeholder: String, text: Binding<String>, required: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(label).fontWeight(.medium)
                if required { Text("*").foregroundColor(.red) }
            }
            TextField(placeholder, text: text).textFieldStyle(.roundedBorder)
        }
        .padding(.vertical, 8)
    }

    // fills the fields from a pasted address. the host and port still go through validateInputs, and the
    // clipboard text is never shown or kept, it may hold a password
    private func applyPasted(_ text: String) {
        guard let proxy = ProxyURL.parse(text, defaultType: proxyType) else {
            pasteError = "That is not a proxy address. Use socks5://host:1080, http://host:8080 or host:port, and write special characters of a login as %40 for @ and %23 for #."
            return
        }
        pasteError = ""
        // a login typed for another proxy is never sent on to a new host. it is kept only when the pasted
        // address is the same host without a login, for example to change just the port
        if !proxy.username.isEmpty || proxy.host != proxyHost {
            username = proxy.username
            password = proxy.password
        }
        proxyType = proxy.type
        proxyHost = proxy.host
        proxyPort = String(proxy.port)
        validateInputs()
    }

    private func validateInputs() {
        if !proxyHost.isEmpty {
            let validCharsIPv6 = CharacterSet(charactersIn: "0123456789abcdefABCDEF:")
            let isIPv6 = proxyHost.rangeOfCharacter(from: validCharsIPv6.inverted) == nil && proxyHost.contains(":")
            let ipv4Parts = proxyHost.split(separator: ".")
            let isIPv4 = ipv4Parts.count == 4 && ipv4Parts.allSatisfy { Int($0).map { $0 >= 0 && $0 <= 255 } ?? false }
            let domainPattern = "^([a-zA-Z0-9]([a-zA-Z0-9\\-]{0,61}[a-zA-Z0-9])?\\.)*[a-zA-Z0-9]([a-zA-Z0-9\\-]{0,61}[a-zA-Z0-9])?$"
            let isDomain = NSPredicate(format: "SELF MATCHES %@", domainPattern).evaluate(with: proxyHost) || proxyHost == "localhost"
            if !isIPv4 && !isIPv6 && !isDomain {
                validationError = "Invalid proxy IP/domain"
                return
            }
        }
        if !proxyPort.isEmpty {
            if let port = Int(proxyPort) {
                if port < 1 || port > 65535 {
                    validationError = "Port must be between 1 and 65535"
                    return
                }
            } else {
                validationError = "Port must be a valid number"
                return
            }
        }
        validationError = ""
    }

    private func save() {
        guard let port = Int(proxyPort) else { return }
        let config = ProxyBridgeViewModel.ProxyConfig(
            id: existing?.id ?? UUID().uuidString,
            name: configName.trimmingCharacters(in: .whitespaces),
            type: proxyType,
            host: proxyHost,
            port: port,
            username: username.isEmpty ? nil : username,
            password: password.isEmpty ? nil : password,
            sendDomain: sendDomain
        )
        if existing != nil {
            viewModel.updateProxyConfig(config)
        } else {
            viewModel.addProxyConfig(config)
        }
    }
}
