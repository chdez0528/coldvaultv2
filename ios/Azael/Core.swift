import UIKit

/// The wallet itself: Go code, see phone-core/cmd/azael-phone.
enum Core {
    /// Requests can wait minutes for the person at the device, so never on the main thread.
    private static let queue = DispatchQueue(label: "azael.requests", qos: .userInitiated, attributes: .concurrent)

    struct Answer {
        var status: Int
        var mime: String
        var policy: String
        var body: Data

        static func json(_ value: [String: Any], status: Int = 200) -> Answer {
            let body = (try? JSONSerialization.data(withJSONObject: value)) ?? Data("{}".utf8)
            return Answer(status: status, mime: "application/json", policy: "default-src 'none'", body: body)
        }
    }

    static func start() {
        let host = AzaelHost(
            open: { id, milliseconds in Radio.shared.open(id, milliseconds: milliseconds) },
            send: { id, packet in
                guard let packet else { return 0 }
                return Radio.shared.send(id, Data(bytes: packet, count: 64)) ? 1 : 0
            },
            close: { id in Radio.shared.close(id) },
            link: { text in
                guard let text, let url = URL(string: String(cString: text)), url.scheme == "https" else { return }
                DispatchQueue.main.async { UIApplication.shared.open(url) }
            },
            guard: { open, bytes, size, out, room in
                guard let bytes, let out, size > 0 else { return -1 }
                let data = Data(bytes: bytes, count: Int(size))
                guard let result = open != 0 ? Safe.open(data) : Safe.lock(data), result.count <= Int(room) else { return -1 }
                result.copyBytes(to: out, count: result.count)
                return Int32(result.count)
            })
        #if targetEnvironment(simulator)
        let simulator: Int32 = 1 // no Bluetooth there: uses Azael Simulator on the Mac
        #else
        let simulator: Int32 = 0
        #endif
        folder().withCString { AzaelStart(UnsafeMutablePointer(mutating: $0), host, simulator) }
    }

    /// Holds the pairing key, locked by Safe, and the list of sent payments. Neither goes into a backup.
    private static func folder() -> String {
        let files = FileManager.default
        var url = files.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Azael", isDirectory: true)
        try? files.createDirectory(at: url, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
        return url.path
    }

    /// Calls `done` on the main thread.
    static func request(_ method: String, _ path: String, _ body: Data, done: @escaping (Answer) -> Void) {
        queue.async {
            let answer = method.withCString { method in
                path.withCString { path in
                    body.withUnsafeBytes { bytes in
                        AzaelRequest(UnsafeMutablePointer(mutating: method), UnsafeMutablePointer(mutating: path),
                                     UnsafeMutableRawPointer(mutating: bytes.baseAddress), Int32(bytes.count))
                    }
                }
            }
            let result = Answer(
                status: Int(answer.status),
                mime: answer.mime.map { String(cString: $0) } ?? "text/plain",
                policy: answer.policy.map { String(cString: $0) } ?? "default-src 'none'",
                body: answer.body.map { Data(bytes: $0, count: Int(answer.size)) } ?? Data())
            AzaelFree(answer)
            DispatchQueue.main.async { done(result) }
        }
    }

    /// The person is busy with the device: pairing, or checking a payment or an address.
    static var busy: Bool { AzaelBusy() == 1 }
}
