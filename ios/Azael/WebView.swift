import SwiftUI
import WebKit

/// Shows the pages of phone-core/internal/companion. They load from inside the app, over a scheme that only this view
/// knows: there is no local web server, and no page from the internet can open here.
struct WebView: UIViewRepresentable {
    static let home = URL(string: "azael://app/")!

    func makeCoordinator() -> Pages { Pages() }

    func makeUIView(context: Context) -> WKWebView {
        let setup = WKWebViewConfiguration()
        setup.setURLSchemeHandler(context.coordinator, forURLScheme: "azael")
        setup.websiteDataStore = .nonPersistent()
        let view = WKWebView(frame: .zero, configuration: setup)
        view.navigationDelegate = context.coordinator
        view.allowsLinkPreview = false
        view.isOpaque = false
        view.backgroundColor = UIColor(named: "Background")
        view.scrollView.backgroundColor = view.backgroundColor
        view.scrollView.contentInsetAdjustmentBehavior = .never // the pages leave room for the camera themselves
        #if DEBUG
        if #available(iOS 16.4, *) { view.isInspectable = true }
        #endif
        view.load(URLRequest(url: WebView.home))
        return view
    }

    func updateUIView(_ view: WKWebView, context: Context) {}
}

/// Everything here runs on the main thread.
final class Pages: NSObject, WKURLSchemeHandler, WKNavigationDelegate {
    private var active = Set<ObjectIdentifier>()

    func webView(_ view: WKWebView, start task: WKURLSchemeTask) {
        let request = task.request, key = ObjectIdentifier(task)
        guard let url = request.url, url.scheme == "azael", url.host == "app" else {
            return task.didFailWithError(URLError(.badURL))
        }
        active.insert(key)
        let finish = { (answer: Core.Answer) in
            guard self.active.remove(key) != nil else { return } // the page went away: WebKit takes no answer now
            let headers = ["Content-Type": answer.mime, "Content-Length": String(answer.body.count), "Cache-Control": "no-store",
                           "X-Content-Type-Options": "nosniff", "Content-Security-Policy": answer.policy]
            task.didReceive(HTTPURLResponse(url: url, statusCode: answer.status, httpVersion: "HTTP/1.1", headerFields: headers)!)
            task.didReceive(answer.body)
            task.didFinish()
        }
        let method = request.httpMethod ?? "GET", body = Pages.body(of: request)
        switch (method, url.path) {
        case ("POST", "/api/copy"):
            let text = (try? JSONSerialization.jsonObject(with: body) as? [String: Any])?["Text"] as? String
            if let text { UIPasteboard.general.string = text }
            finish(.json(["ok": text != nil], status: text == nil ? 400 : 200))
        case ("POST", "/api/scan"):
            Scanner.scan(over: view) { result in
                switch result {
                case .success(let text): finish(.json(["text": text]))
                case .failure(let problem): finish(.json(["error": problem.localizedDescription], status: 400))
                }
            }
        default:
            Core.request(method, url.path, body) { answer in
                if url.path == "/api/state" { UIApplication.shared.isIdleTimerDisabled = Core.busy }
                finish(answer)
            }
        }
    }

    func webView(_ view: WKWebView, stop task: WKURLSchemeTask) { active.remove(ObjectIdentifier(task)) }

    private static func body(of request: URLRequest) -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        var body = Data(), part = [UInt8](repeating: 0, count: 4096)
        stream.open()
        defer { stream.close() }
        while body.count <= 1 << 16 {
            let n = stream.read(&part, maxLength: part.count)
            if n <= 0 { break }
            body.append(contentsOf: part[..<n])
        }
        return body
    }

    func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(action.request.url?.scheme == "azael" && action.targetFrame?.isMainFrame == true ? .allow : .cancel)
    }

    func webViewWebContentProcessDidTerminate(_ view: WKWebView) {
        view.load(URLRequest(url: WebView.home)) // iOS ended the page to save memory
    }
}
