import XCTest
import NIOCore
import NIOSSH
@testable import TunnelCore

final class ProxyParsingTests: XCTestCase {

    func testParseHostPortVariants() {
        let plain = ProxyConnectionHandler.parseHostPort("localhost:8080", defaultPort: 80)
        XCTAssertEqual(plain?.host, "localhost")
        XCTAssertEqual(plain?.port, 8080)

        let defaulted = ProxyConnectionHandler.parseHostPort("grafana.lan", defaultPort: 3000)
        XCTAssertEqual(defaulted?.host, "grafana.lan")
        XCTAssertEqual(defaulted?.port, 3000)

        let ipv6 = ProxyConnectionHandler.parseHostPort("[::1]:8443", defaultPort: 443)
        XCTAssertEqual(ipv6?.host, "::1")
        XCTAssertEqual(ipv6?.port, 8443)

        let ipv6NoPort = ProxyConnectionHandler.parseHostPort("[2001:db8::1]", defaultPort: 443)
        XCTAssertEqual(ipv6NoPort?.host, "2001:db8::1")
        XCTAssertEqual(ipv6NoPort?.port, 443)

        let withUser = ProxyConnectionHandler.parseHostPort("user@example.com:2222", defaultPort: 22)
        XCTAssertEqual(withUser?.host, "example.com")
        XCTAssertEqual(withUser?.port, 2222)

        XCTAssertNil(ProxyConnectionHandler.parseHostPort("", defaultPort: 80))
        XCTAssertNil(ProxyConnectionHandler.parseHostPort("host:notaport", defaultPort: 80))
        XCTAssertNil(ProxyConnectionHandler.parseHostPort("host:70000", defaultPort: 80))
        XCTAssertNil(ProxyConnectionHandler.parseHostPort("host:0", defaultPort: 80))
        XCTAssertNil(ProxyConnectionHandler.parseHostPort("::1:80", defaultPort: 80))
    }

    func testParseAbsoluteHTTPTarget() {
        let simple = ProxyConnectionHandler.parseAbsoluteHTTPTarget("http://localhost:8080/hello?x=1")
        XCTAssertEqual(simple?.host, "localhost")
        XCTAssertEqual(simple?.port, 8080)
        XCTAssertEqual(simple?.path, "/hello?x=1")

        let noPath = ProxyConnectionHandler.parseAbsoluteHTTPTarget("http://example.com")
        XCTAssertEqual(noPath?.host, "example.com")
        XCTAssertEqual(noPath?.port, 80)
        XCTAssertEqual(noPath?.path, "/")

        let queryOnly = ProxyConnectionHandler.parseAbsoluteHTTPTarget("http://example.com:3000?a=b")
        XCTAssertEqual(queryOnly?.port, 3000)
        XCTAssertEqual(queryOnly?.path, "/?a=b")

        let ipv6 = ProxyConnectionHandler.parseAbsoluteHTTPTarget("http://[::1]:9000/x")
        XCTAssertEqual(ipv6?.host, "::1")
        XCTAssertEqual(ipv6?.port, 9000)
        XCTAssertEqual(ipv6?.path, "/x")

        XCTAssertNil(ProxyConnectionHandler.parseAbsoluteHTTPTarget("https://example.com/"))
        XCTAssertNil(ProxyConnectionHandler.parseAbsoluteHTTPTarget("/relative/path"))
        XCTAssertNil(ProxyConnectionHandler.parseAbsoluteHTTPTarget("http:///nohost"))
    }

    func testAliasMapping() {
        let aliases = ["grafana.lan": "127.0.0.1", "API.Internal": "10.0.0.5"]
        XCTAssertEqual(ProxyConnectionHandler.mapHost("grafana.lan", aliases: aliases), "127.0.0.1")
        XCTAssertEqual(ProxyConnectionHandler.mapHost("GRAFANA.LAN.", aliases: aliases), "127.0.0.1")
        XCTAssertEqual(ProxyConnectionHandler.mapHost("api.internal", aliases: aliases), "10.0.0.5")
        XCTAssertEqual(ProxyConnectionHandler.mapHost("localhost", aliases: aliases), "localhost")
        XCTAssertEqual(ProxyConnectionHandler.mapHost("other.lan", aliases: aliases), "other.lan")
    }

    func testFindHTTPHeaderEnd() {
        var buffer = ByteBuffer(string: "GET http://localhost:8080/ HTTP/1.1\r\nHost: localhost\r\n\r\nBODY")
        let length = ProxyConnectionHandler.findHTTPHeaderEnd(in: buffer)
        let head = "GET http://localhost:8080/ HTTP/1.1\r\nHost: localhost\r\n\r\n"
        XCTAssertEqual(length, head.utf8.count)
        buffer.moveReaderIndex(forwardBy: length!)
        XCTAssertEqual(String(buffer: buffer), "BODY")

        let partial = ByteBuffer(string: "GET / HTTP/1.1\r\nHost: localhost\r\n")
        XCTAssertNil(ProxyConnectionHandler.findHTTPHeaderEnd(in: partial))
    }

    func testHostKeyFingerprintMatchesOpenSSH() throws {
        // Well-known example Ed25519 public key; fingerprint from `ssh-keygen -lf`.
        let publicKey = try NIOSSHPublicKey(
            openSSHPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example"
        )
        let hostKey = HostKey(publicKey: publicKey)
        XCTAssertEqual(hostKey.algorithm, "ssh-ed25519")
        XCTAssertEqual(hostKey.fingerprint, "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")
        XCTAssertTrue(hostKey.openSSHKey.hasPrefix("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"))
    }

    func testPEMBodyExtraction() {
        let pem = """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAA
        AAAA
        -----END OPENSSH PRIVATE KEY-----
        """
        XCTAssertEqual(OpenSSHPrivateKeyParser.pemBody(pem, label: "OPENSSH PRIVATE KEY"), "b3BlbnNzaC1rZXktdjEAAAAA" + "AAAA")
        XCTAssertNil(OpenSSHPrivateKeyParser.pemBody("not a key", label: "OPENSSH PRIVATE KEY"))
    }

    func testPrivateKeyParserRejectsGarbage() {
        XCTAssertThrowsError(try OpenSSHPrivateKeyParser.privateKey(fromPEM: ""))
        XCTAssertThrowsError(try OpenSSHPrivateKeyParser.privateKey(fromPEM: "hello world"))
        XCTAssertThrowsError(try OpenSSHPrivateKeyParser.privateKey(fromPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"))
    }
}
