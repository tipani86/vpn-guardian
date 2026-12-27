#if !CLT_TESTS
import XCTest
@testable import VPNGuardianCore
#else
import Foundation
#endif

private func release(_ tag: String) -> Data { Data(#"{"tag_name":"\#(tag)","html_url":"https://example.invalid/x"}"#.utf8) }

final class UpdateCheckTests: XCTestCase {
    func testOnlyANewerValidTagIsOffered() {
        XCTAssertEqual(UpdateCheck.parse(release("v1.0.1"), current: "1.0.0"),
                       .available(version: "1.0.1", page: URL(string: "https://github.com/tipani86/vpn-guardian/releases/tag/v1.0.1")!))
        XCTAssertEqual(UpdateCheck.parse(release("v1.10.0"), current: "1.9.9"),
                       .available(version: "1.10.0", page: URL(string: "https://github.com/tipani86/vpn-guardian/releases/tag/v1.10.0")!))
        XCTAssertEqual(UpdateCheck.parse(release("v1.0.1"), current: "1.0.1"), .upToDate)
        XCTAssertEqual(UpdateCheck.parse(release("v1.0.0"), current: "1.0.1"), .upToDate)
        for bad in ["v1.0", "v1.0.1-beta", "v+1.0.1", "v1..1", "../evil", ""] {
            XCTAssertEqual(UpdateCheck.parse(release(bad), current: "1.0.0"), .failed("unexpected release data"), bad)
        }
        XCTAssertEqual(UpdateCheck.parse(Data("not json".utf8), current: "1.0.0"), .failed("unexpected release data"))
    }

    func testCheckReportsUnreachableGitHub() async {
        let down: CommandRunner = { _, _, _ in ProcessOutput(status: 22, stdout: Data()) }
        let result = await UpdateCheck.check(current: "1.0.0", run: down)
        XCTAssertEqual(result, .failed("GitHub could not be reached"))
        let up: CommandRunner = { path, args, _ in
            XCTAssertEqual(path, GuardedCommands.curl)
            XCTAssertEqual(args.last, UpdateCheck.apiURL)
            return ProcessOutput(status: 0, stdout: release("v2.0.0"))
        }
        let newer = await UpdateCheck.check(current: "1.0.1", run: up)
        XCTAssertEqual(newer, .available(version: "2.0.0", page: URL(string: "https://github.com/tipani86/vpn-guardian/releases/tag/v2.0.0")!))
    }
}
