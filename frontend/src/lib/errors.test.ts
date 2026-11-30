import { describe, expect, it, vi } from "vitest";

const isCallError = vi.hoisted(() => vi.fn());
vi.mock("mygo-runtime", () => ({ isCallError }));

import { INTERNAL_ERROR, toAppError } from "./errors";

function callError(message: string): Error {
  isCallError.mockReturnValue(true);
  return Object.assign(new Error(message), { name: "CallError" });
}

describe("toAppError", () => {
  it("解析后端的单行 JSON", () => {
    const e = callError('{"code":"ldap.bind.invalid_credentials","message":"用户名或密码不正确","stage":"bind","hint":"检查账号格式","retryable":false}');
    expect(toAppError(e)).toEqual({
      code: "ldap.bind.invalid_credentials",
      message: "用户名或密码不正确",
      stage: "bind",
      hint: "检查账号格式",
      retryable: false,
    });
  });

  it("非 JSON 的 CallError 归为 internal，且不回显原文", () => {
    const e = callError("panic: password=hunter2");
    const got = toAppError(e);
    expect(got).toEqual(INTERNAL_ERROR);
    expect(JSON.stringify(got)).not.toContain("hunter2");
  });

  it("缺字段的 JSON 归为 internal", () => {
    expect(toAppError(callError('{"foo":1}'))).toEqual(INTERNAL_ERROR);
  });

  it("非 CallError 归为 internal", () => {
    isCallError.mockReturnValue(false);
    expect(toAppError(new Error('{"code":"x","message":"y"}'))).toEqual(INTERNAL_ERROR);
    expect(toAppError("oops")).toEqual(INTERNAL_ERROR);
  });
});
