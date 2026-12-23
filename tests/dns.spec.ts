import { describe, expect, it } from "vitest";

function isEncrypted(server: string): boolean {
  return /^(https|tls|quic|h3|sdns):\/\//i.test(server.trim());
}

describe("dns policy", () => {
  it("rejects plaintext upstreams", () => {
    expect(isEncrypted("8.8.8.8")).toBe(false);
    expect(isEncrypted("udp://1.1.1.1")).toBe(false);
    expect(isEncrypted("https://1.1.1.1/dns-query")).toBe(true);
  });
});
