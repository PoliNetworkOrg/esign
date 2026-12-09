// Renders background.html to background.png (660×400) and background@2x.png (1320×800), the .dmg window's background.
// Run on a Mac from the repository root: swift packaging/macos/dmg/render.swift
import AppKit
import WebKit

let dir = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "packaging/macos/dmg")
let width = 660.0, height = 400.0

final class Renderer: NSObject, WKNavigationDelegate {
    let view = WKWebView(frame: NSRect(x: 0, y: 0, width: width, height: height))
    func start() {
        view.navigationDelegate = self
        view.loadFileURL(dir.appendingPathComponent("background.html"), allowingReadAccessTo: dir)
    }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        // Let fonts and the logo settle before the first snapshot.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self.snapshot(scale: 1) }
    }
    func snapshot(scale: Int) {
        let config = WKSnapshotConfiguration()
        config.rect = NSRect(x: 0, y: 0, width: width, height: height)
        config.snapshotWidth = NSNumber(value: width * Double(scale))
        config.afterScreenUpdates = true
        view.takeSnapshot(with: config) { image, error in
            guard let image else { fatalError("snapshot failed: \(String(describing: error))") }
            let w = Int(width) * scale, h = Int(height) * scale
            let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h, bitsPerSample: 8,
                                       samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                       bytesPerRow: 0, bitsPerPixel: 0)!
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
            NSGraphicsContext.current?.imageInterpolation = .high
            image.draw(in: NSRect(x: 0, y: 0, width: w, height: h))
            NSGraphicsContext.restoreGraphicsState()
            // 72 dpi per point, so that Finder shows the @2x image at the same size as the 1x one.
            rep.size = NSSize(width: width, height: height)
            let name = scale == 1 ? "background.png" : "background@\(scale)x.png"
            try! rep.representation(using: .png, properties: [:])!.write(to: dir.appendingPathComponent(name))
            print(dir.appendingPathComponent(name).path)
            if scale == 1 { self.snapshot(scale: 2) } else { exit(0) }
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let renderer = Renderer()
renderer.start()
app.run()
