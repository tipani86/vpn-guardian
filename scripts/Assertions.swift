// Minimal fail-fast assertions for the Command Line Tools (no XCTest framework).
class XCTestCase {}
func XCTFail(_ reason: String) { fatalError(reason) }
func XCTAssertEqual<T: Equatable>(_ a: T, _ b: T, _ message: String = "", line: UInt = #line) {
    precondition(a == b, "line \(line): \(a) != \(b) \(message)")
}
func XCTAssertTrue(_ value: Bool, _ message: String = "", line: UInt = #line) {
    precondition(value, "line \(line): \(message)")
}
func XCTAssertFalse(_ value: Bool, _ message: String = "", line: UInt = #line) {
    XCTAssertTrue(!value, message, line: line)
}
func XCTAssertNil<T>(_ value: T?, _ message: String = "", line: UInt = #line) {
    XCTAssertTrue(value == nil, message, line: line)
}
func XCTAssertNotNil<T>(_ value: T?, line: UInt = #line) {
    XCTAssertTrue(value != nil, line: line)
}
func XCTAssertLessThan<T: Comparable>(_ a: T, _ b: T, line: UInt = #line) {
    XCTAssertTrue(a < b, line: line)
}
