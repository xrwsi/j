import Foundation
import Combine
import CommonCrypto
import Security

private final class LocalTrustDelegate: NSObject, URLSessionDelegate {
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

struct SignalStatus {
    var Antenna_Status: String?
    var INTF_Current_Access_Technology: String?
    var INTF_Network_In_Use: String?
    var INTF_Current_Band: String?
    var INTF_Cell_ID: String?
    var INTF_PhyCell_ID: String?
    var INTF_RFCN: String?
    var INTF_RSRP: String?
    var INTF_RSRQ: String?
    var INTF_SINR: String?
    var INTF_RSSI: String?
    var INTF_Uplink_Bandwidth: String?
    var INTF_Downlink_Bandwidth: String?
    var NSA_Band: String?
    var NSA_PhyCellID: String?
    var NSA_RFCN: String?
    var NSA_RSRP: String?
    var NSA_RSRQ: String?
    var NSA_SINR: String?
    var NSA_RSSI: String?

    init() {}

    init(dict: [String: Any]) {
        func str(_ keys: String...) -> String? {
            for k in keys {
                if let val = dict[k], !(val is NSNull) {
                    if let s = val as? String {
                        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !t.isEmpty { return t }
                    } else if let n = val as? NSNumber {
                        return n.stringValue
                    } else {
                        let s = "\(val)".trimmingCharacters(in: .whitespacesAndNewlines)
                        if !s.isEmpty { return s }
                    }
                }
            }
            return nil
        }

        self.Antenna_Status = str("Antenna_Status", "INTF_Antenna_Status")
        self.INTF_Current_Access_Technology = str("INTF_Current_Access_Technology")
        self.INTF_Network_In_Use = str("INTF_Network_In_Use")
        self.INTF_Current_Band = str("INTF_Current_Band")
        self.INTF_Cell_ID = str("INTF_Cell_ID", "INTF_CellID")
        self.INTF_PhyCell_ID = str("INTF_PhyCell_ID", "INTF_PhyCellID")
        self.INTF_RFCN = str("INTF_RFCN", "INTF_EARFCN")
        self.INTF_RSRP = str("INTF_RSRP")
        self.INTF_RSRQ = str("INTF_RSRQ")
        self.INTF_SINR = str("INTF_SINR")
        self.INTF_RSSI = str("INTF_RSSI")
        self.INTF_Uplink_Bandwidth = str("INTF_Uplink_Bandwidth")
        self.INTF_Downlink_Bandwidth = str("INTF_Downlink_Bandwidth")
        self.NSA_Band = str("NSA_Band", "NR_Band")
        self.NSA_PhyCellID = str("NSA_PhyCellID", "NSA_PhyCell_ID")
        self.NSA_RFCN = str("NSA_RFCN", "NSA_NRARFCN")
        self.NSA_RSRP = str("NSA_RSRP")
        self.NSA_RSRQ = str("NSA_RSRQ")
        self.NSA_SINR = str("NSA_SINR")
        self.NSA_RSSI = str("NSA_RSSI")
    }

    var enbID: String {
        guard let cidStr = INTF_Cell_ID, let cid = Int(cidStr) else { return "-" }
        return String(cid / 256)
    }

    var primaryEarfcn: String {
        guard let rfcn = INTF_RFCN else { return "-" }
        return rfcn.components(separatedBy: ",").first ?? "-"
    }

    var antennaText: String {
        if Antenna_Status == "1" { return "داخلية (INT)" }
        if Antenna_Status != nil { return "خارجية (EXT)" }
        return "-"
    }
}

struct EncryptedLoginPayload: Codable {
    let content: String
    let key: String
    let iv: String
}

struct LoginRequest: Codable {
    let Input_Account: String
    let Input_Passwd: String
    let currLang: String
    let RememberPassword: Int
}

@MainActor
class ZyxelManager: ObservableObject {
    @Published var routerIP: String = UserDefaults.standard.string(forKey: "routerIP") ?? "192.168.1.1"
    @Published var username: String = UserDefaults.standard.string(forKey: "username") ?? "admin"
    @Published var password: String = UserDefaults.standard.string(forKey: "password") ?? ""

    @Published var isLoggedIn: Bool = false
    @Published var isLoading: Bool = false
    @Published var isSuccessAlert: Bool = false
    @Published var isPollingPaused: Bool = false
    @Published var statusMessage: String = ""
    @Published var signal: SignalStatus = SignalStatus()

    @Published var selectedBands: Set<String> = ["B1", "B3", "n78"]
    @Published var selectedMode: String = "Auto"

    private var sessionKey: String = ""
    private var aesKey: String = ""
    private var timer: Timer?
    private let session: URLSession
    private let trustDelegate = LocalTrustDelegate()

    let lteBands = ["B1", "B3", "B5", "B7", "B8", "B20", "B28", "B32", "B38", "B40", "B41", "B42", "B43"]
    let nrBands = ["n1", "n3", "n5", "n7", "n8", "n20", "n28", "n38", "n40", "n41", "n77", "n78"]
    let modes = [
        ("Auto", "تلقائي (5G / 4G)"),
        ("NR5G-NSA", "5G NSA فقط"),
        ("NR5G-SA", "5G SA فقط"),
        ("LTE", "4G LTE فقط")
    ]

    init() {
        let config = URLSessionConfiguration.default
        config.httpCookieAcceptPolicy = .always
        config.httpShouldSetCookies = true
        config.timeoutIntervalForRequest = 8
        self.session = URLSession(configuration: config, delegate: trustDelegate, delegateQueue: nil)
    }

    private var baseURL: String {
        let trimmed = routerIP.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("https://") {
            return trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        }
        let cleaned = trimmed
            .replacingOccurrences(of: "http://", with: "", options: .caseInsensitive)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return "http://\(cleaned)"
    }

    // MARK: - Helpers for Flexible JSON & Hybrid Crypto
    private func anyToString(_ val: Any?) -> String? {
        guard let v = val, !(v is NSNull) else { return nil }
        if let s = v as? String { return s }
        if let n = v as? NSNumber { return n.stringValue }
        return "\(v)"
    }

    private func parseJSONObject(from data: Data) -> [String: Any]? {
        guard let rawObj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        if let content = rawObj["content"] as? String,
           let iv = rawObj["iv"] as? String,
           !aesKey.isEmpty,
           let decStr = decryptAES(base64Content: content, base64Key: aesKey, base64IV: iv),
           let decData = decStr.data(using: .utf8),
           let decObj = try? JSONSerialization.jsonObject(with: decData) as? [String: Any] {
            return decObj
        }
        return rawObj
    }

    private func stripASN1SubjectPublicKeyInfoHeader(_ spkiData: Data) -> Data {
        let bytes = [UInt8](spkiData)
        guard bytes.count > 24, bytes[0] == 0x30, bytes[1] == 0x82 else { return spkiData }
        if let bitStringIdx = bytes.firstIndex(of: 0x03), bitStringIdx + 4 < bytes.count {
            if bytes[bitStringIdx + 1] == 0x82 && bytes[bitStringIdx + 4] == 0x00 {
                return Data(bytes[(bitStringIdx + 5)...])
            } else if bytes[bitStringIdx + 1] == 0x81 && bytes[bitStringIdx + 3] == 0x00 {
                return Data(bytes[(bitStringIdx + 4)...])
            }
        }
        return spkiData
    }

    private func encryptRSA(data: Data, pemPublicKey: String) -> Data? {
        let cleanBase64 = pemPublicKey
            .replacingOccurrences(of: "-----BEGIN PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----END PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----BEGIN RSA PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----END RSA PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: " ", with: "")

        guard let derData = Data(base64Encoded: cleanBase64, options: .ignoreUnknownCharacters) else { return nil }
        let pkcs1Data = stripASN1SubjectPublicKeyInfoHeader(derData)

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 2048
        ]

        var error: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(pkcs1Data as CFData, attributes as CFDictionary, &error) ??
                           SecKeyCreateWithData(derData as CFData, attributes as CFDictionary, &error) else {
            return nil
        }

        guard let cipherData = SecKeyCreateEncryptedData(secKey, .rsaEncryptionPKCS1, data as CFData, &error) else {
            return nil
        }
        return cipherData as Data
    }

    private func decryptAES(base64Content: String, base64Key: String, base64IV: String) -> String? {
        guard let data = Data(base64Encoded: base64Content, options: .ignoreUnknownCharacters),
              let keyData = Data(base64Encoded: base64Key, options: .ignoreUnknownCharacters) else {
            return nil
        }

        var ivData: Data
        if let decodedIV = Data(base64Encoded: base64IV, options: .ignoreUnknownCharacters), decodedIV.count >= kCCBlockSizeAES128 {
            ivData = decodedIV.prefix(kCCBlockSizeAES128)
        } else if let utf8IV = base64IV.data(using: .utf8), utf8IV.count >= kCCBlockSizeAES128 {
            ivData = utf8IV.prefix(kCCBlockSizeAES128)
        } else {
            return nil
        }

        let bufferSize = data.count + kCCBlockSizeAES128
        var buffer = Data(count: bufferSize)
        var numBytesDecrypted: size_t = 0

        let status = buffer.withUnsafeMutableBytes { bufferBytes in
            data.withUnsafeBytes { dataBytes in
                ivData.withUnsafeBytes { ivBytes in
                    keyData.withUnsafeBytes { keyBytes in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyBytes.baseAddress, keyData.count,
                            ivBytes.baseAddress,
                            dataBytes.baseAddress, data.count,
                            bufferBytes.baseAddress, bufferSize,
                            &numBytesDecrypted
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess else { return nil }
        buffer.removeSubrange(numBytesDecrypted..<buffer.count)
        while buffer.last == 0 {
            buffer.removeLast()
        }
        return String(data: buffer, encoding: .utf8)
    }

    private func encryptAES(jsonString: String, base64Key: String) -> [String: String]? {
        guard let data = jsonString.data(using: .utf8),
              let keyData = Data(base64Encoded: base64Key, options: .ignoreUnknownCharacters) else {
            return nil
        }

        var ivBytes = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
        _ = SecRandomCopyBytes(kSecRandomDefault, kCCBlockSizeAES128, &ivBytes)
        let ivData = Data(ivBytes)

        let bufferSize = data.count + kCCBlockSizeAES128
        var buffer = Data(count: bufferSize)
        var numBytesEncrypted: size_t = 0

        let status = buffer.withUnsafeMutableBytes { bufferBytes in
            data.withUnsafeBytes { dataBytes in
                ivData.withUnsafeBytes { ivPtr in
                    keyData.withUnsafeBytes { keyPtr in
                        CCCrypt(
                            CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyPtr.baseAddress, keyData.count,
                            ivPtr.baseAddress,
                            dataBytes.baseAddress, data.count,
                            bufferBytes.baseAddress, bufferSize,
                            &numBytesEncrypted
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess else { return nil }
        buffer.removeSubrange(numBytesEncrypted..<buffer.count)
        return [
            "content": buffer.base64EncodedString(),
            "iv": ivData.base64EncodedString()
        ]
    }

    private func fetchRSAPublicKey() async -> String? {
        guard let url = URL(string: "\(baseURL)/getRSAPublickKey") else { return nil }
        guard let (data, response) = try? await session.data(from: url),
              let httpResp = response as? HTTPURLResponse, httpResp.statusCode == 200,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        return (json["RSAPublicKey"] as? String) ?? (json["RSAPublickKey"] as? String)
    }

    // MARK: - Authentication
    func login() async {
        guard !password.isEmpty else {
            isSuccessAlert = false
            statusMessage = "أدخل كلمة مرور الراوتر أولاً"
            return
        }

        isLoading = true
        statusMessage = ""

        UserDefaults.standard.set(routerIP.trimmingCharacters(in: .whitespaces), forKey: "routerIP")
        UserDefaults.standard.set(username.trimmingCharacters(in: .whitespaces), forKey: "username")
        UserDefaults.standard.set(password, forKey: "password")

        guard let url = URL(string: "\(baseURL)/UserLogin") else {
            isLoading = false
            isSuccessAlert = false
            statusMessage = "عنوان IP غير صحيح"
            return
        }

        let encodedPassword = Data(password.utf8).base64EncodedString()
        let rawLoginPayload = LoginRequest(
            Input_Account: username.trimmingCharacters(in: .whitespaces),
            Input_Passwd: encodedPassword,
            currLang: "en",
            RememberPassword: 1
        )

        guard let rawLoginData = try? JSONEncoder().encode(rawLoginPayload),
              let rawLoginString = String(data: rawLoginData, encoding: .utf8) else {
            isLoading = false
            return
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        if let rsaPem = await fetchRSAPublicKey() {
            var randomKeyBytes = [UInt8](repeating: 0, count: 32)
            _ = SecRandomCopyBytes(kSecRandomDefault, 32, &randomKeyBytes)
            let sessionAesKeyBase64 = Data(randomKeyBytes).base64EncodedString()

            if let aesEncrypted = encryptAES(jsonString: rawLoginString, base64Key: sessionAesKeyBase64),
               let contentB64 = aesEncrypted["content"],
               let ivB64 = aesEncrypted["iv"],
               let keyUtf8Data = sessionAesKeyBase64.data(using: .utf8),
               let rsaEncryptedKey = encryptRSA(data: keyUtf8Data, pemPublicKey: rsaPem) {

                self.aesKey = sessionAesKeyBase64
                let encPayload = EncryptedLoginPayload(
                    content: contentB64,
                    key: rsaEncryptedKey.base64EncodedString(),
                    iv: ivB64
                )
                request.httpBody = try? JSONEncoder().encode(encPayload)
            } else {
                request.httpBody = rawLoginData
            }
        } else {
            request.httpBody = rawLoginData
        }

        do {
            let (data, response) = try await session.data(for: request)
            guard let httpResp = response as? HTTPURLResponse else {
                isLoading = false
                isSuccessAlert = false
                statusMessage = "تعذر الاتصال بالراوتر"
                return
            }

            if let json = parseJSONObject(from: data) {
                let resultStr = anyToString(json["result"]) ?? ""
                let sk = anyToString(json["sessionkey"])
                    ?? anyToString(json["SessionKey"])
                    ?? anyToString(json["zySessionKey"])
                    ?? ""

                if resultStr == "ZCFG_SUCCESS" || (httpResp.statusCode == 200 && !sk.isEmpty) {
                    self.sessionKey = sk
                    if let serverAes = anyToString(json["AesKey"]) ?? anyToString(json["aesKey"]), !serverAes.isEmpty {
                        self.aesKey = serverAes
                    }
                    if self.sessionKey.isEmpty {
                        await fetchSessionKeyFallback()
                    }
                    await fetchCurrentBands()
                    self.isLoggedIn = true
                    self.isPollingPaused = false
                    self.isSuccessAlert = true
                    self.statusMessage = ""
                    startMonitoring()
                } else if resultStr == "Decrypt Fail" {
                    isSuccessAlert = false
                    statusMessage = "فشل فك تشفير الدخول (Decrypt Fail)"
                } else if !resultStr.isEmpty {
                    isSuccessAlert = false
                    statusMessage = "فشل الدخول: \(resultStr)"
                } else {
                    let preview = String((String(data: data, encoding: .utf8) ?? "").prefix(140))
                    isSuccessAlert = false
                    statusMessage = "رد غير متوقع (\(httpResp.statusCode)): \(preview)"
                }
            } else if httpResp.statusCode != 200 {
                let preview = String((String(data: data, encoding: .utf8) ?? "").prefix(100))
                isSuccessAlert = false
                statusMessage = "فشل تسجيل الدخول (رمز \(httpResp.statusCode)): \(preview)"
            } else {
                let preview = String((String(data: data, encoding: .utf8) ?? "").prefix(140))
                isSuccessAlert = false
                statusMessage = "استجابة غير متوقعة: \(preview)"
            }
        } catch {
            isSuccessAlert = false
            statusMessage = "تعذر الوصول للراوتر: \(error.localizedDescription)"
        }

        isLoading = false
    }

    private func fetchSessionKeyFallback() async {
        guard let url = URL(string: "\(baseURL)/cgi-bin/DAL?oid=session_key") else { return }
        if let (data, _) = try? await session.data(from: url),
           let json = parseJSONObject(from: data) {
            if let key = anyToString(json["sessionkey"]) ?? anyToString(json["zySessionKey"]), !key.isEmpty {
                self.sessionKey = key
                return
            }
            if let obj = (json["Object"] as? [[String: Any]])?.first,
               let key = anyToString(obj["sessionkey"]) ?? anyToString(obj["zySessionKey"]), !key.isEmpty {
                self.sessionKey = key
            }
        }
    }

    private func fetchCurrentBands() async {
        guard let url = URL(string: "\(baseURL)/cgi-bin/DAL?oid=cellwan_band") else { return }
        if let (data, _) = try? await session.data(from: url),
           let json = parseJSONObject(from: data),
           let obj = (json["Object"] as? [[String: Any]])?.first {
            if let prefBands = anyToString(obj["INTF_Preferred_Bands"]), !prefBands.isEmpty {
                let list = prefBands.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                if list.count < 18 {
                    self.selectedBands = Set(list)
                }
            }
            if let prefTech = anyToString(obj["INTF_Preferred_Access_Technology"]), !prefTech.isEmpty {
                self.selectedMode = prefTech
            }
        }
    }

    // MARK: - Live Monitoring
    func togglePolling() {
        isPollingPaused.toggle()
        if isPollingPaused {
            stopMonitoring()
        } else {
            startMonitoring()
        }
    }

    func startMonitoring() {
        stopMonitoring()
        guard !isPollingPaused else { return }
        Task { await fetchStatus() }
        timer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { await self?.fetchStatus() }
        }
    }

    func stopMonitoring() {
        timer?.invalidate()
        timer = nil
    }

    func fetchStatus() async {
        guard let url = URL(string: "\(baseURL)/cgi-bin/DAL?oid=cellwan_status") else { return }
        do {
            let (data, response) = try await session.data(from: url)
            if let httpResp = response as? HTTPURLResponse, (httpResp.statusCode == 403 || httpResp.statusCode == 401) {
                stopMonitoring()
                isLoggedIn = false
                isSuccessAlert = false
                statusMessage = "انتهت الجلسة، يرجى إعادة الاتصال"
                return
            }

            if let json = parseJSONObject(from: data),
               let obj = (json["Object"] as? [[String: Any]])?.first {
                self.signal = SignalStatus(dict: obj)
            }
        } catch {
            // Ignore transient polling errors
        }
    }

    // MARK: - Generic PUT Sender (with auto-fallback between Encrypted and Plain JSON)
    private func executePutRequest(url: URL, bodyData: Data) async throws -> (Data, HTTPURLResponse?) {
        var request = URLRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !sessionKey.isEmpty {
            request.setValue(sessionKey, forHTTPHeaderField: "CSRFToken")
            request.setValue(sessionKey, forHTTPHeaderField: "X-CSRF-Token")
            request.setValue(sessionKey, forHTTPHeaderField: "zySessionKey")
        }
        request.httpBody = bodyData
        let (data, response) = try await session.data(for: request)
        return (data, response as? HTTPURLResponse)
    }

    private func sendPut(oid: String, payloadDict: [String: Any], successMsg: String) async {
        isLoading = true
        let keyParam = sessionKey.isEmpty ? "" : "&sessionkey=\(sessionKey)"
        guard let url = URL(string: "\(baseURL)/cgi-bin/DAL?oid=\(oid)\(keyParam)"),
              let plainData = try? JSONSerialization.data(withJSONObject: payloadDict) else {
            isLoading = false
            return
        }

        var primaryData = plainData
        var usedEncryption = false
        if !aesKey.isEmpty,
           let rawString = String(data: plainData, encoding: .utf8),
           let encryptedDict = encryptAES(jsonString: rawString, base64Key: aesKey),
           let encData = try? JSONSerialization.data(withJSONObject: encryptedDict) {
            primaryData = encData
            usedEncryption = true
        }

        do {
            var (data, httpResp) = try await executePutRequest(url: url, bodyData: primaryData)

            // Fallback to plain JSON if router rejected encrypted DAL PUT
            if usedEncryption, (httpResp?.statusCode ?? 0) != 200 {
                (data, httpResp) = try await executePutRequest(url: url, bodyData: plainData)
            }

            if let resp = httpResp, resp.statusCode == 200 {
                if let json = parseJSONObject(from: data),
                   let res = anyToString(json["result"]), !res.isEmpty {
                    if res == "ZCFG_SUCCESS" {
                        isSuccessAlert = true
                        statusMessage = successMsg
                    } else {
                        isSuccessAlert = false
                        statusMessage = "خطأ من الراوتر: \(res)"
                    }
                } else {
                    isSuccessAlert = true
                    statusMessage = successMsg
                }
            } else {
                isSuccessAlert = false
                statusMessage = "رفض الراوتر الأمر (رمز الخطأ \(httpResp?.statusCode ?? 0))"
            }
        } catch {
            isSuccessAlert = false
            statusMessage = "فشل الإرسال: \(error.localizedDescription)"
        }

        isLoading = false
    }

    // MARK: - Controls
    func applyBands(resetAll: Bool = false) async {
        let bandsToApply: String
        let modeToApply: String

        if resetAll {
            bandsToApply = (lteBands + nrBands).joined(separator: ",")
            modeToApply = "Auto"
            selectedBands.removeAll()
            selectedMode = "Auto"
        } else {
            guard !selectedBands.isEmpty else {
                isSuccessAlert = false
                statusMessage = "اختر تردداً واحداً على الأقل!"
                return
            }
            bandsToApply = Array(selectedBands).sorted().joined(separator: ",")
            modeToApply = selectedMode
        }

        let payload: [String: Any] = [
            "INTF_Preferred_Access_Technology": modeToApply,
            "INTF_Preferred_Bands": bandsToApply
        ]

        let msg = resetAll ? "تمت إعادة الترددات للوضع التلقائي (Auto)" : "تم تطبيق (\(bandsToApply)) بنجاح! انتظر 10 ثوانٍ."
        await sendPut(oid: "cellwan_band", payloadDict: payload, successMsg: msg)
    }

    func rebootRouter() async {
        isLoading = true
        let keyParam = sessionKey.isEmpty ? "" : "?sessionkey=\(sessionKey)"
        guard let url = URL(string: "\(baseURL)/cgi-bin/Reboot\(keyParam)") else {
            isLoading = false
            return
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        if !sessionKey.isEmpty {
            request.setValue(sessionKey, forHTTPHeaderField: "CSRFToken")
            request.setValue(sessionKey, forHTTPHeaderField: "zySessionKey")
        }
        _ = try? await session.data(for: request)
        isSuccessAlert = true
        statusMessage = "تم إرسال أمر إعادة تشغيل الراوتر..."
        isLoading = false
    }

    func logout() {
        stopMonitoring()
        isLoggedIn = false
        sessionKey = ""
        aesKey = ""
        statusMessage = ""
        signal = SignalStatus()
    }
}
