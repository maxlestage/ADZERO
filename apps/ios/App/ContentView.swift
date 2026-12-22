import NetworkExtension
import SwiftUI
import UIKit

struct ContentView: View {
    @EnvironmentObject private var protection: Protection
    @EnvironmentObject private var model: EngineModel
    @State private var explaining = false
    @State private var listName = ""
    @State private var listURL = ""
    @State private var listKind = ListKind.ads
    @State private var domain = ""

    var body: some View {
        NavigationView {
            List {
                protectionSection
                if let snapshot = model.snapshot {
                    statisticsSection(snapshot.status.statistics)
                    listsSection(snapshot.lists)
                    detectionsSection(snapshot.detections)
                    allowedSection(snapshot.allowed)
                } else if let failure = model.failure {
                    Section { Text(failure).foregroundColor(.red) }
                }
                aboutSection
            }
            .listStyle(.insetGrouped)
            .navigationTitle("ADZERO")
            .refreshable { model.refresh() }
        }
        .navigationViewStyle(.stack)
        .sheet(isPresented: $explaining) { explanation }
        .alert("ADZERO", isPresented: messageShown, actions: { Button("OK") {} }, message: { Text(model.message ?? "") })
        .alert("ADZERO", isPresented: errorShown, actions: { Button("OK") {} }, message: { Text(protection.error ?? "") })
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
            model.refresh()
        }
        .onChange(of: protection.status) { _ in model.refresh() }
    }

    // MARK: Protection

    private var protectionSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                Label(stateText, systemImage: protection.isActive ? "checkmark.shield.fill" : "shield.slash")
                    .font(.headline)
                    .foregroundColor(protection.isActive ? .green : .secondary)
                if !protection.isActive {
                    Text("ADZERO crée son propre VPN, local à cet appareil : aucun abonnement, aucun compte, aucun serveur à configurer.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }
            .padding(.vertical, 4)

            Button(protection.isActive ? "Désactiver la protection" : "Activer la protection") {
                if protection.isActive {
                    Task { await protection.disable() }
                } else if protection.configured {
                    Task { await protection.enable() }
                } else {
                    // Avant la demande d'iOS : expliquer que ce VPN est celui d'ADZERO, local.
                    explaining = true
                }
            }
            .font(.headline)

            if protection.configured {
                Toggle("Toujours active", isOn: Binding(
                    get: { protection.alwaysOn },
                    set: { on in Task { await protection.setAlwaysOn(on) } }))
            }
            if protection.isActive {
                HStack {
                    Button("Pause 30 min") { model.perform { try $0.pause(minutes: 30); return nil } }
                    Spacer()
                    Button("Reprendre") { model.perform { try $0.resume(); return nil } }
                }
                .buttonStyle(.borderless)
            }
        } footer: {
            Text("Le relais privé iCloud et les profils DNS chiffrés font passer les requêtes de Safari ou de tout l’appareil ailleurs : ADZERO ne peut alors rien filtrer pour elles.")
        }
    }

    private var stateText: String {
        switch protection.status {
        case .connected:
            if let paused = model.snapshot?.status.pausedUntil {
                return "En pause jusqu’à \(Self.time(paused))"
            }
            return model.snapshot?.status.protectionActive == false
                ? "Tunnel actif, aucune liste : rien n’est bloqué"
                : "Protection active"
        case .connecting, .reasserting: return "Démarrage…"
        case .disconnecting: return "Arrêt…"
        default: return "Protection désactivée"
        }
    }

    private var explanation: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("iOS va vous demander d’autoriser ADZERO à « ajouter des configurations VPN ». Ce VPN est créé par ADZERO lui-même : vous n’avez rien à acheter ni à installer.")
                    bullet("Il reste sur l’appareil : votre trafic ne part vers aucun serveur d’ADZERO, votre adresse IP et votre vitesse ne changent pas.")
                    bullet("Seules les requêtes DNS (les noms des sites demandés) y passent, pour reconnaître les domaines publicitaires et les traqueurs. Le reste du trafic n’est ni lu ni détourné.")
                    bullet("L’indicateur VPN apparaît en haut de l’écran tant que la protection est active.")
                    bullet("iOS n’accepte qu’un VPN actif à la fois : si vous en activez un autre, ADZERO s’arrête.")
                    Button {
                        explaining = false
                        Task { await protection.enable() }
                    } label: {
                        Text("Continuer").font(.headline).frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .padding(.top, 8)
                }
                .padding()
            }
            .navigationTitle("Un VPN local")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Annuler") { explaining = false } }
            }
        }
    }

    private func bullet(_ text: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "checkmark.circle.fill").foregroundColor(.accentColor)
            Text(text)
        }
    }

    // MARK: Moteur

    private func statisticsSection(_ s: Statistics) -> some View {
        Section("Statistiques") {
            row("Publicités neutralisées", "\(s.adsNeutralized) sur \(s.adsDetected)")
            row("Traqueurs bloqués", "\(s.trackersBlocked)")
            row("Temps gagné estimé", "\(s.timeSavedSeconds / 60) min")
            if s.failures > 0 { row("Échecs", "\(s.failures)") }
        }
    }

    private func listsSection(_ lists: [ListSourceInfo]) -> some View {
        Section {
            if lists.isEmpty {
                Text("Aucune liste. Ajoutez une liste de domaines (format hosts ou un domaine par ligne), en HTTPS.")
                    .foregroundColor(.secondary)
            }
            ForEach(lists, id: \.name) { list in
                VStack(alignment: .leading, spacing: 4) {
                    Text(list.name).font(.headline)
                    Text("\(list.kind == .ads ? "Publicités" : "Traqueurs") · \(list.rules) règles · \(list.lastUpdated.map(Self.time) ?? "jamais mise à jour")\(list.enabled ? "" : " · désactivée")")
                        .font(.footnote).foregroundColor(.secondary)
                    if let key = list.signingKeyId {
                        Text("Signée (clé \(key))").font(.footnote).foregroundColor(.secondary)
                    }
                    if list.rolledBack {
                        Text("Retour arrière en vigueur : la version annulée n’est pas réinstallée (voulu).")
                            .font(.footnote).foregroundColor(.secondary)
                    } else if let error = list.lastError {
                        Text(error).font(.footnote).foregroundColor(.orange)
                    }
                    HStack {
                        Button(list.enabled ? "Désactiver" : "Activer") {
                            model.perform { try $0.setListEnabled(name: list.name, enabled: !list.enabled); return nil }
                        }
                        Spacer()
                        Button("Version précédente") {
                            model.perform { _ = try $0.rollbackList(name: list.name); return "Version précédente remise." }
                        }
                        Spacer()
                        Button("Retirer", role: .destructive) {
                            model.perform { try $0.removeList(name: list.name); return nil }
                        }
                    }
                    .font(.footnote)
                    .buttonStyle(.borderless)
                    .padding(.top, 2)
                }
                .padding(.vertical, 2)
            }
            TextField("Nom de la liste", text: $listName)
            TextField("Adresse https:// de la liste", text: $listURL)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .disableAutocorrection(true)
            Picker("Nature", selection: $listKind) {
                Text("Publicités").tag(ListKind.ads)
                Text("Traqueurs").tag(ListKind.trackers)
            }
            .pickerStyle(.segmented)
            HStack {
                Button("Ajouter") {
                    let name = listName.trimmingCharacters(in: .whitespaces)
                    let url = listURL.trimmingCharacters(in: .whitespaces)
                    guard !name.isEmpty, !url.isEmpty else {
                        model.message = "Indiquez un nom et une adresse."
                        return
                    }
                    let kind = listKind
                    model.perform {
                        try $0.addList(name: name, url: url, kind: kind)
                        return "Liste ajoutée : lancez une mise à jour pour la télécharger."
                    }
                    listName = ""
                    listURL = ""
                }
                Spacer()
                Button(model.busy ? "Mise à jour…" : "Mettre à jour") { model.updateLists() }
                    .disabled(model.busy)
            }
            .buttonStyle(.borderless)
        } header: {
            Text("Listes")
        } footer: {
            Text("Les listes recommandées couvrent les publicités du monde entier et de chaque région ; elles sont ajoutées d’office. Vérifiées chaque jour ; une nouvelle version n’est installée que si elle est saine. Sur iPhone, préférez des listes de moins de 100 000 domaines au total : iOS limite la mémoire de l’extension.")
        }
    }

    private func detectionsSection(_ detections: [DetectionInfo]) -> some View {
        Section("Dernières détections") {
            if detections.isEmpty {
                Text("Aucune détection récente.").foregroundColor(.secondary)
            }
            ForEach(detections, id: \.id) { d in
                VStack(alignment: .leading, spacing: 4) {
                    Text(d.blockedHost ?? d.kindLabel).font(.subheadline.weight(.semibold))
                    Text("\(Self.time(d.at)) · \(d.kindLabel) · confiance \(d.confidence) %")
                        .font(.footnote).foregroundColor(.secondary)
                    Text(d.explanation).font(.footnote)
                    Button("Signaler un faux positif") {
                        model.perform { engine in
                            try engine.reportFalsePositive(id: d.id).map { "\($0) est désormais autorisé." }
                                ?? "Signalement enregistré."
                        }
                    }
                    .font(.footnote)
                    .buttonStyle(.borderless)
                }
                .padding(.vertical, 2)
            }
        }
    }

    private func allowedSection(_ allowed: [String]) -> some View {
        Section("Domaines autorisés") {
            if allowed.isEmpty {
                Text("Aucun domaine autorisé manuellement.").foregroundColor(.secondary)
            }
            ForEach(allowed, id: \.self) { Text($0) }
                .onDelete { offsets in
                    let domains = offsets.map { allowed[$0] }
                    model.perform { engine in
                        for domain in domains { _ = try engine.disallowDomain(domain: domain) }
                        return nil
                    }
                }
            HStack {
                TextField("exemple.fr", text: $domain)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .disableAutocorrection(true)
                Button("Autoriser") {
                    let value = domain.trimmingCharacters(in: .whitespaces)
                    guard !value.isEmpty else { return }
                    model.perform { _ = try $0.allowDomain(domain: value); return nil }
                    domain = ""
                }
                .buttonStyle(.borderless)
            }
        }
    }

    private var aboutSection: some View {
        Section {
            NavigationLink("Licences", destination: LicensesView())
            row("Version", version())
        } footer: {
            Text("ADZERO — logiciel propriétaire. Filtrage DNS uniquement : les publicités insérées dans les flux vidéo ne sont pas supprimées, et rien de ce que vous regardez n’est enregistré.")
        }
    }

    // MARK: Outils

    private func row(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
            Spacer()
            Text(value).foregroundColor(.secondary)
        }
    }

    private var messageShown: Binding<Bool> {
        Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil } })
    }

    private var errorShown: Binding<Bool> {
        Binding(get: { protection.error != nil }, set: { if !$0 { protection.error = nil } })
    }

    static func time(_ seconds: Int64) -> String {
        DateFormatter.localizedString(
            from: Date(timeIntervalSince1970: TimeInterval(seconds)), dateStyle: .short, timeStyle: .short)
    }
}

struct LicensesView: View {
    private let text: String = ["LICENSE", "THIRD-PARTY-mobile"].compactMap { name in
        Bundle.main.url(forResource: name, withExtension: name == "LICENSE" ? nil : "txt")
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) }
    }.joined(separator: "\n\n")

    var body: some View {
        ScrollView {
            Text(text.isEmpty ? "Mentions introuvables." : text)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .padding()
        }
        .navigationTitle("Licences")
        .navigationBarTitleDisplayMode(.inline)
    }
}
