import SwiftUI

// edits the connection log filters of the active profile (#315). every change is saved and applies to new entries
struct LogFiltersView: View {
    @ObservedObject var viewModel: ProxyBridgeViewModel
    @State private var filters: [LogFilter] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Log Filters").font(.title2).fontWeight(.semibold)
                Spacer()
                Button(action: { filters.append(LogFilter()) }) {
                    Label("Add Filter", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
            }
            .padding()

            Text("Decide which connections are kept in the log of profile \"\(viewModel.activeProfile)\". A matching Exclude filter hides a connection. If there are Include filters, a connection is kept only when one of them matches. Empty or * matches anything, * and ? are wildcards. Only new connections are affected.")
                .font(.callout)
                .foregroundColor(.secondary)
                .padding(.horizontal)
                .padding(.bottom, 8)

            if filters.isEmpty {
                Spacer()
                Text("No filters: every connection is logged.")
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity)
                Spacer()
            } else {
                List {
                    ForEach($filters) { $f in
                        HStack {
                            Picker("", selection: $f.include) {
                                Text("Exclude").tag(false)
                                Text("Include").tag(true)
                            }
                            .labelsHidden()
                            .frame(width: 95)
                            TextField("Process", text: $f.process)
                            TextField("Destination", text: $f.destination)
                            TextField("Port", text: $f.port).frame(width: 70)
                            Picker("", selection: $f.proto) {
                                ForEach(LogFilter.protocols, id: \.self) { Text($0) }
                            }
                            .labelsHidden()
                            .frame(width: 75)
                            Picker("", selection: $f.action) {
                                ForEach(LogFilter.actions, id: \.self) { Text($0) }
                            }
                            .labelsHidden()
                            .frame(width: 150)
                            Button(action: { filters.removeAll { $0.id == f.id } }) {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .foregroundColor(.red)
                            .help("Delete")
                        }
                        .textFieldStyle(.roundedBorder)
                    }
                }
            }
        }
        .frame(minWidth: 820, minHeight: 360)
        .onAppear { filters = viewModel.logFilters }
        .onChange(of: filters) { viewModel.setLogFilters($0) }
        // another profile has its own filters
        .onChange(of: viewModel.activeProfile) { _ in filters = viewModel.logFilters }
    }
}
