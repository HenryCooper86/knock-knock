import AVFoundation
import SwiftUI
import UIKit

/// Reads a link from a code on a screen. The pictures are looked at on this
/// phone and none is kept. What was read is shown before anything is done
/// with it.
struct Scan: View {
    let found: (String) -> Void
    let close: () -> Void
    @State private var allowed: Bool?
    @State private var other = false
    @State private var problem: String?

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            if allowed == true, problem == nil {
                Camera(
                    read: { text in
                        if text.hasPrefix("knock://") { found(text) } else { other = true }
                    },
                    failed: { problem = "The camera could not be opened. You can paste the link instead." })
                    .ignoresSafeArea()
            }
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Text("Scan a code").font(.title2.weight(.semibold)).foregroundStyle(.white).accessibilityAddTraits(.isHeader)
                    Spacer()
                    Button(action: close) {
                        Icon("close", size: 22).foregroundStyle(.white).padding(10).background(.white.opacity(0.16), in: Circle())
                    }
                    .accessibilityLabel("Close")
                }
                Spacer()
                Text(caption).font(.callout).foregroundStyle(.white).fixedSize(horizontal: false, vertical: true)
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.black.opacity(0.55), in: RoundedRectangle(cornerRadius: 16))
                if allowed == false {
                    Button("Open Settings") {
                        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                    }
                    .font(.body.weight(.semibold)).foregroundStyle(.white).padding(.top, 14)
                }
            }
            .padding(20)
        }
        .task {
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized: allowed = true
            case .notDetermined: allowed = await AVCaptureDevice.requestAccess(for: .video)
            default: allowed = false
            }
        }
    }

    private var caption: String {
        if let problem { return problem }
        if allowed == false { return "This app may not use the camera. Allow it in Settings, or paste the link instead." }
        if other { return "That code is not a knock link. Ask your admin for the code of a join link or an invite." }
        return "Point the camera at the code on your admin's screen."
    }
}

private struct Camera: UIViewRepresentable {
    let read: (String) -> Void
    let failed: () -> Void

    func makeCoordinator() -> Reader { Reader(read: read, failed: failed) }

    func makeUIView(context: Context) -> Preview {
        let view = Preview()
        view.preview.session = context.coordinator.session
        view.preview.videoGravity = .resizeAspectFill
        context.coordinator.start()
        return view
    }

    func updateUIView(_ view: Preview, context: Context) {}

    static func dismantleUIView(_ view: Preview, coordinator: Reader) { coordinator.stop() }

    final class Preview: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var preview: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
    }

    final class Reader: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        let session = AVCaptureSession()
        private let read: (String) -> Void
        private let failed: () -> Void
        private let work = DispatchQueue(label: "knock.camera")
        private var last = ""

        init(read: @escaping (String) -> Void, failed: @escaping () -> Void) {
            self.read = read
            self.failed = failed
        }

        func start() {
            work.async {
                guard let camera = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: camera), self.session.canAddInput(input) else {
                    DispatchQueue.main.async(execute: self.failed)
                    return
                }
                let output = AVCaptureMetadataOutput()
                guard self.session.canAddOutput(output) else {
                    DispatchQueue.main.async(execute: self.failed)
                    return
                }
                self.session.addInput(input)
                self.session.addOutput(output)
                output.setMetadataObjectsDelegate(self, queue: .main)
                output.metadataObjectTypes = [.qr]
                self.session.startRunning()
            }
        }

        func stop() {
            work.async { self.session.stopRunning() }
        }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
            guard let text = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue, text != last else { return }
            last = text
            read(text)
        }
    }
}
