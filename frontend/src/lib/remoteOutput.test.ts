import { describe, expect, it } from "vitest";
import { appendCapped, decodeBase64, StreamDecoder } from "./remoteOutput";

function b64(bytes: number[]): string {
  return btoa(String.fromCharCode(...bytes));
}

describe("decodeBase64", () => {
  it("还原原始字节，不做文本转换", () => {
    expect(Array.from(decodeBase64(b64([0x00, 0xff, 0x41])))).toEqual([0x00, 0xff, 0x41]);
  });
});

describe("StreamDecoder", () => {
  it("多字节字符跨块时等后续字节到齐再输出，不产生乱码", () => {
    // "中" 的 UTF-8 是 E4 B8 AD，拆成两段送达。
    const dec = new StreamDecoder();
    expect(dec.push(decodeBase64(b64([0xe4, 0xb8])))).toBe("");
    expect(dec.push(decodeBase64(b64([0xad, 0x41])))).toBe("中A");
  });
});

describe("appendCapped", () => {
  it("未超过上限时原样追加", () => {
    expect(appendCapped("ab", "cd", 10)).toEqual({ text: "abcd", dropped: false });
  });

  it("超过上限时只保留末尾，并标记已丢弃", () => {
    expect(appendCapped("abcd", "efgh", 5)).toEqual({ text: "defgh", dropped: true });
  });

  it("截断点落在代理对中间时多丢一个代码单元，不留下半个代理项", () => {
    // "😀" 在 UTF-16 中是两个代码单元；保留 2 个时截断点正好落在它的低位代理上。
    expect(appendCapped("", "x😀y", 2)).toEqual({ text: "y", dropped: true });
  });
});
