import SwiftUI

// Builds or edits a chain: 2 to 6 of the ordinary proxies, in the order the traffic goes through them.
struct ProxyChainEditorView: View {
    @ObservedObject var viewModel: ProxyBridgeViewModel
    var existing: ProxyBridgeViewModel.ProxyConfig?
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var hopIds: [String] = []

    private var candidates: [ProxyBridgeViewModel.ProxyConfig] { viewModel.ordinaryProxies }
    private var isSaveDisabled: Bool {
        !(ProxyChain.minHops...ProxyChain.maxHops).contains(hopIds.count) || hopIds.contains { hop($0) == nil }
    }

    private func hop(_ id: String) -> ProxyBridgeViewModel.ProxyConfig? { candidates.first { $0.id == id } }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "link").font(.title2).foregroundColor(.accentColor)
                Text(existing == nil ? "Add Proxy Chain" : "Edit Proxy Chain").font(.title2).fontWeight(.semibold)
                Spacer()
            }
            .padding()
            .background(Color(NSColor.controlBackgroundColor))

            Divider()

            Form {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Name").fontWeight(.medium)
                        TextField("Optional, e.g. Office then Cloud", text: $name).textFieldStyle(.roundedBorder)
                    }
                    .padding(.vertical, 8)

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Proxies, first to last").fontWeight(.medium)
                            Text("*").foregroundColor(.red)
                            Spacer()
                            Text("\(hopIds.count) of \(ProxyChain.maxHops)").font(.caption).foregroundColor(.secondary)
                        }
                        ForEach(Array(hopIds.enumerated()), id: \.offset) { index, id in
                            HStack {
                                Text(verbatim: "\(index + 1).").foregroundColor(.secondary)
                                Text(hop(id)?.displayName ?? "Missing proxy").foregroundColor(hop(id) == nil ? .red : .primary)
                                Spacer()
                                Button { hopIds.swapAt(index, index - 1) } label: { Image(systemName: "arrow.up") }
                                    .disabled(index == 0)
                                Button { hopIds.swapAt(index, index + 1) } label: { Image(systemName: "arrow.down") }
                                    .disabled(index == hopIds.count - 1)
                                Button { hopIds.remove(at: index) } label: { Image(systemName: "trash") }
                                    .foregroundColor(.red)
                            }
                            .buttonStyle(.borderless)
                        }
                        Menu("Add a proxy") {
                            ForEach(candidates) { proxy in
                                Button(proxy.displayName) { hopIds.append(proxy.id) }
                            }
                        }
                        .disabled(hopIds.count >= ProxyChain.maxHops || candidates.isEmpty)
                        if candidates.isEmpty {
                            Text("Add at least two proxies first.").font(.caption).foregroundColor(.secondary)
                        }
                    }
                    .padding(.vertical, 8)

                    Text("The traffic goes through the proxies from top to bottom. Only the last one is asked to connect to the destination, the others are only told the address of the next one. Each proxy sees the traffic that is not encrypted by the app itself. Chains carry TCP only, UDP for a rule that uses a chain goes direct.")
                        .font(.caption).foregroundColor(.secondary)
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
        .frame(width: 520, height: 560)
        .onAppear {
            if let existing = existing {
                name = existing.name
                hopIds = existing.chain ?? []
            }
        }
    }

    private func save() {
        let chain = ProxyBridgeViewModel.ProxyConfig(
            id: existing?.id ?? UUID().uuidString,
            name: name.trimmingCharacters(in: .whitespaces),
            type: ProxyChain.type, host: "", port: 0, username: nil, password: nil,
            chain: hopIds
        )
        if existing != nil {
            viewModel.updateProxyConfig(chain)
        } else {
            viewModel.addProxyConfig(chain)
        }
    }
}
