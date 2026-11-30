import { isCallError } from "mygo-runtime";

/** 与 internal/ipc.AppError 的线格式一致（ARCHITECTURE.md §7.2）。 */
export interface AppError {
  code: string;
  message: string;
  stage?: string;
  hint?: string;
  retryable: boolean;
}

export const INTERNAL_ERROR: AppError = {
  code: "internal",
  message: "发生内部错误，详情见本地日志",
  retryable: false,
};

function isAppError(v: unknown): v is AppError {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  return typeof o.code === "string" && o.code !== "" && typeof o.message === "string";
}

/**
 * 页面代码读取错误的唯一入口：
 * CallError → 解析 message 里的单行 JSON；解析失败或非 CallError 一律归为 internal，
 * 且不回显原始文本（可能含未脱敏内容）。
 */
export function toAppError(err: unknown): AppError {
  if (!isCallError(err)) return INTERNAL_ERROR;
  try {
    const parsed: unknown = JSON.parse(err.message);
    if (isAppError(parsed)) {
      const o = parsed as Partial<AppError> & Pick<AppError, "code" | "message">;
      return {
        code: o.code,
        message: o.message,
        stage: typeof o.stage === "string" ? o.stage : undefined,
        hint: typeof o.hint === "string" ? o.hint : undefined,
        retryable: o.retryable === true,
      };
    }
  } catch {
    // 落入下方的 internal
  }
  return INTERNAL_ERROR;
}
