//
//  NFCViewDisplayMessage.swift
//  NFCPassportReader
//
//  Created by Andy Qua on 09/02/2021.
//

import Foundation

@available(iOS 13, macOS 10.15, *)
public enum NFCViewDisplayMessage {
  case requestPresentPassport
  case authenticatingWithPassport(Int)
  case readingDataGroupProgress(DataGroupId, Int)
  case error(NFCPassportReaderError)
  case activeAuthentication
  case successfulRead

  //TOKEN READING
  case requestPresentToken
  case authenticatingWithToken
  case readingDataFile(Int)
  case activeVerification
  case signing
  case successfulDataRead
  case successfulSignature
}

@available(iOS 13, macOS 10.15, *)
extension NFCViewDisplayMessage {
  public var description: String {
    switch self {
    // Passport
    case .requestPresentPassport:
      return "Hold your iPhone near an NFC enabled passport."
    case .authenticatingWithPassport(let progress):
      return "Authenticating with passport\n\n\(handleProgress(percentualProgress: progress))"
    case .readingDataGroupProgress(let dataGroup, let progress):
      return "Reading \(dataGroup)\n\n\(handleProgress(percentualProgress: progress))"
    case .activeAuthentication:
      return "Authenticating"
    case .successfulRead:
      return "Passport read successfully"

    // Token
    case .requestPresentToken:
      return "Hold your iPhone near your signing card."
    case .authenticatingWithToken:
      return "Authenticating with card"
    case .readingDataFile(let progress):
      return "Reading certificate\n\n\(handleProgress(percentualProgress: progress))"
    case .activeVerification:
      return "Verifying PIN.."
    case .successfulDataRead:
      return "Data read successfully"
    case .successfulSignature:
      return "Signature successfully created"
    case .signing:
      return "Performing crypthographic operations on token"

    case .error(let tagError):
      switch tagError {
      case .TagNotValid:
        return "Tag not valid."
      case .MoreThanOneTagFound:
        return "More than 1 tag was found. Please present only 1 tag."
      case .ConnectionError:
        return "Connection error. Please try again."
      case .InvalidMRZKey:
        return "MRZ Key not valid for this document."
      case .ResponseError(let description, let sw1, let sw2):
        return
          "There was a problem communicating with the card. \(description) (\(String(format: "%02X %02X", sw1, sw2)))"
      default:
        return "There was a problem reading the card. Please try again."
      }
    }
  }

  func handleProgress(percentualProgress: Int) -> String {
    let p = min(max(percentualProgress, 0), 100) / 20
    return String(repeating: "🟢 ", count: p) + String(repeating: "⚪️ ", count: 5 - p)
  }
}
