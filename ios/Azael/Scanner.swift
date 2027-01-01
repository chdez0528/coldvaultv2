import AVFoundation
import UIKit

/// The camera, for the QR code of a receiver. What the code means is decided in phone-core/internal/wallet/scan.go.
final class Scanner: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    struct Problem: LocalizedError {
        let errorDescription: String?
        static let denied = Problem(errorDescription: "this app may not use the camera. Allow it in your phone's settings, under Apps, Azael")
        static let none = Problem(errorDescription: "the camera cannot be used now. Type or paste the address")
    }

    private let session = AVCaptureSession()
    private let work = DispatchQueue(label: "azael.camera")
    private var preview: AVCaptureVideoPreviewLayer?
    private var done: ((String) -> Void)?

    /// Gives an empty text when the person closes the camera.
    static func scan(over view: UIView, done: @escaping (Result<String, Problem>) -> Void) {
        AVCaptureDevice.requestAccess(for: .video) { allowed in
            DispatchQueue.main.async {
                guard allowed else { return done(.failure(.denied)) }
                let scanner = Scanner()
                guard let root = view.window?.rootViewController, root.presentedViewController == nil, scanner.prepare() else {
                    return done(.failure(.none))
                }
                scanner.done = { done(.success($0)) }
                scanner.modalPresentationStyle = .fullScreen
                root.present(scanner, animated: true)
            }
        }
    }

    private func prepare() -> Bool {
        let output = AVCaptureMetadataOutput()
        guard let camera = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: camera),
              session.canAddInput(input), session.canAddOutput(output) else { return false }
        session.addInput(input)
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return false }
        output.metadataObjectTypes = [.qr]
        return true
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer

        let hint = UILabel()
        hint.text = "Point the camera at the receiver's QR code"
        hint.textColor = .white
        hint.font = .preferredFont(forTextStyle: .headline)
        hint.adjustsFontForContentSizeCategory = true
        hint.numberOfLines = 0
        hint.textAlignment = .center
        var style = UIButton.Configuration.filled()
        style.title = "Cancel"
        style.baseBackgroundColor = .white
        style.baseForegroundColor = .black
        style.buttonSize = .large
        let cancel = UIButton(configuration: style, primaryAction: UIAction { [weak self] _ in self?.finish("") })
        for part in [hint, cancel] {
            part.translatesAutoresizingMaskIntoConstraints = false
            view.addSubview(part)
        }
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            hint.topAnchor.constraint(equalTo: safe.topAnchor, constant: 24),
            hint.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 24),
            hint.trailingAnchor.constraint(equalTo: safe.trailingAnchor, constant: -24),
            cancel.bottomAnchor.constraint(equalTo: safe.bottomAnchor, constant: -24),
            cancel.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 24),
            cancel.trailingAnchor.constraint(equalTo: safe.trailingAnchor, constant: -24),
        ])
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        work.async { [session] in session.startRunning() }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        work.async { [session] in session.stopRunning() }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard let text = objects.lazy.compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first, !text.isEmpty else { return }
        finish(text)
    }

    private func finish(_ text: String) {
        guard let done else { return }
        self.done = nil
        if !text.isEmpty { UINotificationFeedbackGenerator().notificationOccurred(.success) }
        dismiss(animated: true) { done(text) }
    }
}
