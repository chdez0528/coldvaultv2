import CoreBluetooth

/// Finds an Azael and carries 64-byte packets. It sees only encrypted data, and decides nothing.
/// The service is the one in firmware/radio/main.c.
///
/// open, send and close are called on Go's threads. Everything else runs on `queue`.
final class Radio: NSObject {
    static let shared = Radio()

    private static let service = CBUUID(string: "7F1C0001-9A35-4C0E-8D0C-C01DC01DC01D")
    private static let toDevice = CBUUID(string: "7F1C0002-9A35-4C0E-8D0C-C01DC01DC01D")
    private static let fromDevice = CBUUID(string: "7F1C0003-9A35-4C0E-8D0C-C01DC01DC01D")

    /// As in phone-core/internal/phone/bridge.go.
    private enum Result { static let ok: Int32 = 0, notFound: Int32 = 1, off: Int32 = 2, denied: Int32 = 3, failed: Int32 = 4 }

    /// One result that another thread waits for. Only the first one counts.
    private final class Waiting {
        private let done = DispatchSemaphore(value: 0)
        private var value: Int32?
        func give(_ v: Int32) {
            guard value == nil else { return }
            value = v
            done.signal()
        }
        func take() -> Int32 {
            done.wait()
            return value ?? Result.failed
        }
    }

    private let queue = DispatchQueue(label: "azael.bluetooth", qos: .userInitiated)
    private var central: CBCentralManager?
    private var id: Int32 = 0
    private var search = DispatchTimeInterval.seconds(4)
    private var opening: Waiting?
    private var sending: Waiting?
    private var step = 0
    private var device: CBPeripheral?
    private var output: CBCharacteristic?

    // MARK: Called by Go

    func open(_ id: Int32, milliseconds: Int32) -> Int32 {
        let waiting = Waiting()
        queue.async { self.begin(id, .milliseconds(Int(milliseconds)), waiting) }
        return waiting.take()
    }

    func send(_ id: Int32, _ packet: Data) -> Bool {
        let waiting = Waiting()
        queue.async {
            guard id == self.id, self.opening == nil, self.sending == nil, let device = self.device, let output = self.output else {
                return waiting.give(0)
            }
            self.sending = waiting
            device.writeValue(packet, for: output, type: .withResponse)
            self.queue.asyncAfter(deadline: .now() + 10) {
                guard self.sending === waiting else { return }
                self.lost()
            }
        }
        return waiting.take() == 1
    }

    func close(_ id: Int32) {
        queue.async { if id == self.id { self.end(Result.failed) } }
    }

    // MARK: Opening

    private func begin(_ id: Int32, _ search: DispatchTimeInterval, _ waiting: Waiting) {
        end(Result.failed)
        self.id = id
        self.search = search
        opening = waiting
        deadline(.seconds(60), Result.failed) // room for the question whether Bluetooth is allowed
        if let central {
            centralManagerDidUpdateState(central)
        } else {
            // Made on first use, so that iOS asks for permission when the person starts pairing.
            central = CBCentralManager(delegate: self, queue: queue, options: [CBCentralManagerOptionShowPowerAlertKey: false])
        }
    }

    /// Gives up on the current step of opening. A later call replaces an earlier one.
    private func deadline(_ after: DispatchTimeInterval, _ result: Int32) {
        step += 1
        let mine = step
        queue.asyncAfter(deadline: .now() + after) {
            if self.step == mine, self.opening != nil { self.end(result) }
        }
    }

    /// Ends whatever is going on, and tells those who wait.
    private func end(_ result: Int32) {
        step += 1
        if let central, central.state == .poweredOn {
            if central.isScanning { central.stopScan() }
            if let device { central.cancelPeripheralConnection(device) }
        }
        device?.delegate = nil
        device = nil
        output = nil
        opening?.give(result)
        opening = nil
        sending?.give(0)
        sending = nil
    }

    /// The connection ended by itself.
    private func lost() {
        let open = device != nil && opening == nil
        end(Result.failed)
        if open { AzaelRadioLost(id) }
    }
}

extension Radio: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            guard opening != nil, device == nil, !central.isScanning else { return }
            deadline(search, Result.notFound)
            central.scanForPeripherals(withServices: [Radio.service])
        case .unknown:
            break // iOS is asking the person, or still starting
        case .resetting:
            lost()
        case .unauthorized:
            opening == nil ? lost() : end(Result.denied)
        case .poweredOff:
            opening == nil ? lost() : end(Result.off)
        default:
            opening == nil ? lost() : end(Result.failed)
        }
    }

    func centralManager(_ central: CBCentralManager, didDiscover found: CBPeripheral, advertisementData: [String: Any], rssi: NSNumber) {
        guard opening != nil, device == nil else { return }
        central.stopScan()
        device = found // iOS forgets a device that nobody holds
        found.delegate = self
        deadline(.seconds(10), Result.failed)
        central.connect(found)
    }

    func centralManager(_ central: CBCentralManager, didConnect connected: CBPeripheral) {
        guard connected === device else { return }
        connected.discoverServices([Radio.service])
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect failed: CBPeripheral, error: Error?) {
        if failed === device { lost() }
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral gone: CBPeripheral, error: Error?) {
        if gone === device { lost() }
    }
}

extension Radio: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard peripheral === device else { return }
        guard let service = peripheral.services?.first(where: { $0.uuid == Radio.service }) else { return lost() }
        peripheral.discoverCharacteristics([Radio.toDevice, Radio.fromDevice], for: service)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard peripheral === device else { return }
        guard let output = service.characteristics?.first(where: { $0.uuid == Radio.toDevice }),
              let input = service.characteristics?.first(where: { $0.uuid == Radio.fromDevice }) else { return lost() }
        self.output = output
        peripheral.setNotifyValue(true, for: input)
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor input: CBCharacteristic, error: Error?) {
        guard peripheral === device, input.uuid == Radio.fromDevice else { return }
        guard error == nil, input.isNotifying else { return lost() }
        opening?.give(Result.ok)
        opening = nil
    }

    func peripheral(_ peripheral: CBPeripheral, didWriteValueFor output: CBCharacteristic, error: Error?) {
        guard peripheral === device else { return }
        sending?.give(error == nil ? 1 : 0)
        sending = nil
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor input: CBCharacteristic, error: Error?) {
        guard peripheral === device, error == nil, var value = input.value else { return }
        value.withUnsafeMutableBytes { AzaelRadioReceived(id, $0.baseAddress, Int32($0.count)) }
    }

    func peripheral(_ peripheral: CBPeripheral, didModifyServices invalidated: [CBService]) {
        if peripheral === device, invalidated.contains(where: { $0.uuid == Radio.service }) { lost() }
    }
}
