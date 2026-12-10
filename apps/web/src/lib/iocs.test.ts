import { extractHashes, extractIps, parseV6 } from "./iocs";

describe("extractIps", () => {
  it("finds public v4, skips special ranges, refangs and dedupes", () => {
    const r = extractIps(
      "src=8.8.8.8 dst=10.1.2.3 cgnat 100.64.1.1 doc 203.0.113.9 defanged 1.1.1[.]1 again 8.8.8.8 ver 1.2.3.4.5 bad 999.1.1.1",
    );
    expect(r.public).toEqual(["8.8.8.8", "1.1.1.1"]);
    expect(r.skipped).toEqual(["10.1.2.3", "100.64.1.1", "203.0.113.9"]);
    expect(r.duplicates).toBe(1);
  });

  it("handles IPv6 incl. special ranges", () => {
    const r = extractIps("a 2606:4700:4700::1111 b fe80::1 c ::1 d 2001:db8::5 e ::ffff:10.0.0.1");
    expect(r.public).toEqual(["2606:4700:4700::1111"]);
    expect(r.skipped).toEqual(expect.arrayContaining(["fe80::1", "::1", "2001:db8::5", "::ffff:10.0.0.1"]));
  });

  it("does not take timestamps or versions for IPv6", () => {
    expect(extractIps("12:30:45 build 1.2.3").public).toEqual([]);
  });
});

describe("extractIps CIDR", () => {
  it("expands IPv4 ranges, dedupes against single IPs, refuses huge ranges", () => {
    const r = extractIps("block 8.8.8.0/30 plus 8.8.8.1 and 10.0.0.0/31 and 1.0.0.0/8");
    expect(r.public).toEqual(["8.8.8.0", "8.8.8.1", "8.8.8.2", "8.8.8.3"]);
    expect(r.skipped).toEqual(["10.0.0.0", "10.0.0.1"]);
    expect(r.duplicates).toBe(1);
    expect(r.ranges).toBe(2);
    expect(r.tooLarge).toEqual(["1.0.0.0/8"]);
  });
  it("normalises a host address to its network", () => {
    expect(extractIps("8.8.8.9/31").public).toEqual(["8.8.8.8", "8.8.8.9"]);
  });
});

describe("parseV6", () => {
  it("parses compressed forms", () => {
    expect(parseV6("2001:db8::1")).toEqual([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    expect(parseV6("::")).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
    expect(parseV6("1::2::3")).toBeNull();
  });
});

describe("extractHashes", () => {
  it("finds md5/sha1/sha256 and dedupes case-insensitively", () => {
    const md5 = "44d88612fea8a8f36de82e1278abb02f";
    const sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    const r = extractHashes(`${md5} ${md5.toUpperCase()} f${sha256} ${"a".repeat(33)}`);
    expect(r.hashes).toEqual([md5]);
    expect(r.duplicates).toBe(1);
    expect(extractHashes(`file: ${sha256}`).hashes).toEqual([sha256]);
  });
});

describe("extractHashes file names", () => {
  const a = "44d88612fea8a8f36de82e1278abb02f";
  const b = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
  it("pairs names on the same line and groups repeats", () => {
    const r = extractHashes(`C:\\Users\\x\\evil.exe ${a}\ninvoice.pdf.js,${a}\n${b} https://example.com/x.html 1.2.3`);
    expect(r.hashes).toEqual([a, b]);
    expect(r.duplicates).toBe(1);
    expect(r.names.get(a)).toEqual(["evil.exe", "invoice.pdf.js"]);
    expect(r.names.get(b)).toBeUndefined();
  });
  it("pairs N-th name with N-th hash", () => {
    const r = extractHashes(`one.dll ${a} two.dll ${b}`);
    expect(r.names.get(a)).toEqual(["one.dll"]);
    expect(r.names.get(b)).toEqual(["two.dll"]);
  });
});
