#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tests=(Tests/VPNGuardianCoreTests/*.swift)
# Discover simple, zero-argument XCTest methods. Fail rather than silently skipping a new signature.
awk '
BEGIN { print "@main enum Runner { static func main() async {" }
/^final class .*: XCTestCase/ { suite=$3; sub(/:$/, "", suite) }
/func test/ {
    if (!suite || $0 !~ /^    func test[A-Za-z0-9_]+\(\)( async)? \{/) exit 1
    print "print(\"" suite "." $2 "\")"
    print ($0 ~ / async / ? "await " : "") suite "()." $2
    count++
}
END {
    if (!count) exit 1
    print "print(\"Passed " count " fixture tests\") } }"
}' "${tests[@]}" > "$work/Runner.swift"
swiftc -parse-as-library -D CLT_TESTS Sources/VPNGuardianCore/*.swift "${tests[@]}" \
    scripts/Assertions.swift "$work/Runner.swift" -o "$work/tests"
"$work/tests"
