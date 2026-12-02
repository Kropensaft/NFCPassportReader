#if !os(macOS)
  import CoreNFC

  @available(iOS 15, *)
  extension TagReader {

    public func selectApplet(applet_id: [UInt8]) async throws -> ResponseAPDU {
      displayMessage?(.authenticatingWithToken)
      return try await send(
        cmd: NFCISO7816APDU(
          instructionClass: 0x00, instructionCode: 0xA4,  //SELECT
          p1Parameter: 0x04,  // Select DF by name
          p2Parameter: 0x00,  // First or only occurence
          data: Data(applet_id), expectedResponseLength: 256))
    }

    public func verifyPIN(reference: UInt8, pin: [UInt8]) async throws -> ResponseAPDU {
      displayMessage?(.activeVerification)
      return try await send(
        cmd: NFCISO7816APDU(
          instructionClass: 0x00, instructionCode: 0x20,  //VERIFY
          p1Parameter: 0x00,  //Normal operation
          p2Parameter: reference, data: Data(pin), expectedResponseLength: -1))
    }

    public func setSignatureEnvironment(_ data: [UInt8]) async throws -> ResponseAPDU {
      displayMessage?(.signing)
      return try await send(
        cmd: NFCISO7816APDU(
          instructionClass: 0x00, instructionCode: 0x22,  // MANAGE SECURITY ENVIRONMENT
          p1Parameter: 0x41,  // Verification, encipherement, external authentication and key-aggreement + SET
          p2Parameter: 0xB6,  // Tag of CRT with meaning Control Reference template for digital signature
          data: Data(data), expectedResponseLength: -1))
    }

    public func computeSignature(_ input: [UInt8]) async throws -> [UInt8] {
      let signature = try await send(
        cmd: NFCISO7816APDU(
          instructionClass: 0x00, instructionCode: 0x2A,  // PERFORM SECURITY OPERATION
          p1Parameter: 0x9E,  //Digital signature output
          p2Parameter: 0x9A,  //Data input template
          data: Data(input), expectedResponseLength: 256)
      ).data
      displayMessage?(.successfulSignature)
      return signature
    }

    public func computeSignature() async throws -> [UInt8] {
      let signature = try await send(
        cmd: NFCISO7816APDU(
          instructionClass: 0x00, instructionCode: 0x2A,
          p1Parameter: 0x9E, p2Parameter: 0x9A, data: Data(), expectedResponseLength: 256)
      ).data
      displayMessage?(.successfulSignature)
      return signature
    }

    public func hashForSignature(_ hash: [UInt8]) async throws {
      let data: [UInt8] = [0x90, UInt8(hash.count)] + hash
      _ = try await send(
        cmd: NFCISO7816APDU(
          instructionClass: 0x00, instructionCode: 0x2A,
          p1Parameter: 0x90, p2Parameter: 0xA0, data: Data(data), expectedResponseLength: hash.count
        ))
    }

    public func readFile(_ fid: [UInt8]) async throws -> [UInt8] {
      displayMessage?(.readingDataFile(0))

      // SELECT EF by file ID, request FCP to learn the size
      let sel = try await send(
        cmd: NFCISO7816APDU(
          instructionClass: 0x00, instructionCode: 0xA4,
          p1Parameter: 0x00, p2Parameter: 0x04,  // P2 04 = return FCP
          data: Data(fid), expectedResponseLength: 256))

      let size = fcpFileSize(sel.data) ?? Int.max  // unknown size → read until a short read
      var out: [UInt8] = []

      while out.count < size {
        let chunk = min(256, size - out.count)
        let rb = try await send(
          cmd: NFCISO7816APDU(
            instructionClass: 0x00, instructionCode: 0xB0,  // READ BINARY
            p1Parameter: UInt8((out.count >> 8) & 0x7F),
            p2Parameter: UInt8(out.count & 0xFF),
            data: Data(), expectedResponseLength: chunk == 256 ? 256 : chunk))
        out += rb.data
        if size != Int.max {
          displayMessage?(.readingDataFile(min(100, out.count * 100 / size)))
        }
        if rb.data.count < chunk { break }  // end of file
      }
      return out
    }

    //Trims the DER encoded certificate for parsing
    public func trimDER(_ bytes: [UInt8]) -> [UInt8]? {
      guard bytes.count >= 2, bytes[0] == 0x30 else { return nil }
      var length = 0
      var headerLen = 2
      if bytes[1] & 0x80 == 0 {
        length = Int(bytes[1])
      } else {
        let n = Int(bytes[1] & 0x7F)  // number of length bytes
        guard n > 0, n <= 4, bytes.count >= 2 + n else { return nil }
        length = bytes[2..<(2 + n)].reduce(0) { $0 << 8 | Int($1) }
        headerLen = 2 + n
      }
      let total = headerLen + length
      guard total <= bytes.count else { return nil }
      return Array(bytes[0..<total])
    }

    /// File size from FCP: tag 80 (or 81) inside template 62.
    private func fcpFileSize(_ fcp: [UInt8]) -> Int? {
      var i = (fcp.first == 0x62) ? 2 : 0
      while i + 1 < fcp.count {
        let tag = fcp[i]
        let len = Int(fcp[i + 1])
        if tag == 0x80 || tag == 0x81, i + 2 + len <= fcp.count {
          return fcp[(i + 2)..<(i + 2 + len)].reduce(0) { $0 << 8 | Int($1) }
        }
        i += 2 + len
      }
      return nil
    }

  }
#endif
