import Darwin
import Dispatch
import Foundation
import LocalAuthentication

// The broker supplies the reviewed action through a private pipe.
var input = Data()
while input.count <= 4096 {
    let chunk = FileHandle.standardInput.readData(ofLength: 4097 - input.count)
    if chunk.isEmpty { break }
    input.append(chunk)
}
guard input.count <= 4096,
      let reason = String(data: input, encoding: .utf8),
      !reason.isEmpty else {
    exit(EXIT_FAILURE)
}

let context = LAContext()
let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
context.localizedFallbackTitle = ""
context.touchIDAuthenticationAllowableReuseDuration = 0
guard context.canEvaluatePolicy(policy, error: nil) else {
    exit(EXIT_FAILURE)
}

context.evaluatePolicy(policy, localizedReason: reason) { success, _ in
    exit(success ? EXIT_SUCCESS : EXIT_FAILURE)
}
dispatchMain()
