import { describe, it, expect } from "vitest";
import { createHmac } from "node:crypto";
import { DEFAULT_S2S_MAX_SKEW_SECONDS, resolveS2sMaxSkewSeconds, verifyS2sHeader } from "../s2s-verify.js";

function deriveRecipientSubkey(masterSecret: string, slug: string): string {
  return createHmac("sha256", masterSecret).update(`s2s-recipient:${slug}`).digest("hex");
}

function mintHeader(secret: string, unixSeconds: number): string {
  const message = `t=${unixSeconds}`;
  const hex = createHmac("sha256", secret).update(message).digest("hex");
  return `${message},v1=${hex}`;
}

describe("verifyS2sHeader", () => {
  const MASTER = "test-master-secret-do-not-use-in-prod";
  const threatlockerSubkey = deriveRecipientSubkey(MASTER, "threatlocker");
  const siblingSubkey = deriveRecipientSubkey(MASTER, "knowbe4");
  it("accepts a header minted with this vendor's own derived subkey", () => {
    const now = Math.floor(Date.now() / 1000);
    expect(verifyS2sHeader(mintHeader(threatlockerSubkey, now), threatlockerSubkey)).toBe(true);
  });

  it("REJECTS a header minted for a different vendor's derived subkey (recipient-binding proof)", () => {
    const now = Math.floor(Date.now() / 1000);
    expect(verifyS2sHeader(mintHeader(siblingSubkey, now), threatlockerSubkey)).toBe(false);
  });

  it("rejects a stale timestamp outside the skew window", () => {
    const now = Math.floor(Date.now() / 1000);
    expect(verifyS2sHeader(mintHeader(threatlockerSubkey, now - 301), threatlockerSubkey)).toBe(false);
  });

  it("rejects a future timestamp outside the skew window", () => {
    const now = Math.floor(Date.now() / 1000);
    expect(verifyS2sHeader(mintHeader(threatlockerSubkey, now + 301), threatlockerSubkey)).toBe(false);
  });

  it("accepts a timestamp at the edge of the skew window", () => {
    const now = Math.floor(Date.now() / 1000);
    expect(verifyS2sHeader(mintHeader(threatlockerSubkey, now - 300), threatlockerSubkey)).toBe(true);
  });

  it("rejects a malformed header value", () => {
    expect(verifyS2sHeader("not-a-valid-header", threatlockerSubkey)).toBe(false);
  });

  it("rejects a missing header", () => {
    expect(verifyS2sHeader(undefined, threatlockerSubkey)).toBe(false);
  });

  it("rejects when the secret is empty (dark-by-default guarantee)", () => {
    const now = Math.floor(Date.now() / 1000);
    expect(verifyS2sHeader(mintHeader(threatlockerSubkey, now), "")).toBe(false);
  });

  it("rejects a timestamp that is not a plain decimal integer", () => {
    const now = Math.floor(Date.now() / 1000);
    const hex = mintHeader(threatlockerSubkey, now).split(",v1=")[1];
    expect(verifyS2sHeader(`t=${now},v1=${hex}`, threatlockerSubkey)).toBe(true);
    for (const t of [`0${now}`, `00${now}`, `+${now}`, `${now}.0`, ` ${now}`, ""]) {
      expect(verifyS2sHeader(`t=${t},v1=${hex}`, threatlockerSubkey), t).toBe(false);
    }
  });

  it("rejects an upper-case, short or padded signature and a repeated header", () => {
    const now = Math.floor(Date.now() / 1000);
    const header = mintHeader(threatlockerSubkey, now);
    const hex = header.split(",v1=")[1];
    for (const value of [
      `t=${now},v1=${hex.toUpperCase()}`,
      `t=${now},v1=${hex.slice(0, 62)}`,
      `${header} `,
      ` ${header}`,
      `${header}, ${header}`,
      `v1=${hex},t=${now}`,
      `t=${now}`,
    ]) {
      expect(verifyS2sHeader(value, threatlockerSubkey), value).toBe(false);
    }
  });

  it("applies a narrower window when one is passed", () => {
    const now = Math.floor(Date.now() / 1000);
    expect(verifyS2sHeader(mintHeader(threatlockerSubkey, now - 20), threatlockerSubkey, 30)).toBe(true);
    expect(verifyS2sHeader(mintHeader(threatlockerSubkey, now - 40), threatlockerSubkey, 30)).toBe(false);
    expect(verifyS2sHeader(mintHeader(threatlockerSubkey, now + 40), threatlockerSubkey, 30)).toBe(false);
  });

  it("rejects a tampered signature", () => {
    const now = Math.floor(Date.now() / 1000);
    const header = mintHeader(threatlockerSubkey, now);
    const tampered = header.slice(0, -1) + (header.endsWith("0") ? "1" : "0");
    expect(verifyS2sHeader(tampered, threatlockerSubkey)).toBe(false);
  });
});

describe("resolveS2sMaxSkewSeconds", () => {
  it("keeps the gateway's default when unset or blank", () => {
    expect(DEFAULT_S2S_MAX_SKEW_SECONDS).toBe(300);
    expect(resolveS2sMaxSkewSeconds(undefined)).toEqual({ seconds: 300 });
    expect(resolveS2sMaxSkewSeconds("  ")).toEqual({ seconds: 300 });
  });

  it("accepts a whole number from 1 to the default", () => {
    expect(resolveS2sMaxSkewSeconds("1")).toEqual({ seconds: 1 });
    expect(resolveS2sMaxSkewSeconds(" 60 ")).toEqual({ seconds: 60 });
    expect(resolveS2sMaxSkewSeconds("300")).toEqual({ seconds: 300 });
  });

  it("never widens the window and reports a value it does not use", () => {
    for (const raw of ["0", "301", "3600", "-5", "30s", "1.5", "1e2", "abc"]) {
      expect(resolveS2sMaxSkewSeconds(raw), raw).toEqual({ seconds: 300, invalid: raw });
    }
  });
});
