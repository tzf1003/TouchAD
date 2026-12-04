/**
 * 远程输出的解码与截断。终端与命令输出都以 base64 原始字节送到页面（UTF-8 字符可能跨块），
 * 所以解码要按流保留未完成的字节；截断只保留末尾，避免输出无限增长。
 */

/** 单个输出区保留的最大字符数，超出时丢弃较早的部分。 */
export const OUTPUT_CAP = 200_000;

/** base64 → 原始字节（后端 base64.StdEncoding，标准字母表带填充）。 */
export function decodeBase64(data: string): Uint8Array {
  const bin = atob(data);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

/** 每条输出流各持一个解码器：多字节字符跨块时保留未完成的字节，不会切出乱码。 */
export class StreamDecoder {
  private readonly decoder = new TextDecoder("utf-8");

  push(bytes: Uint8Array): string {
    return this.decoder.decode(bytes, { stream: true });
  }

  /** 流结束时调用，输出残留的不完整字节（替换为 U+FFFD）。 */
  flush(): string {
    return this.decoder.decode();
  }
}

/** 追加文本并截断到 cap 个字符，只保留末尾；截断发生时 dropped 为 true。 */
export function appendCapped(text: string, add: string, cap: number = OUTPUT_CAP): { text: string; dropped: boolean } {
  const joined = text + add;
  if (joined.length <= cap) return { text: joined, dropped: false };
  let start = joined.length - cap;
  // 截断点落在代理对中间时多丢一个代码单元，避免留下半个代理项。
  const code = joined.charCodeAt(start);
  if (code >= 0xdc00 && code <= 0xdfff) start += 1;
  return { text: joined.slice(start), dropped: true };
}
