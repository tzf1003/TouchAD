import { MonitorX } from "lucide-react";

/** 在普通浏览器里打开（没有 MyGo 运行时）时的错误态：不伪造数据（AGENTS.md「真实连接，不造假」）。 */
export function NoRuntime() {
  return (
    <div className="flex h-full items-center justify-center p-8">
      <div role="alert" className="max-w-md space-y-3 text-center">
        <MonitorX className="mx-auto size-10 text-muted-foreground" />
        <h1 className="text-lg font-semibold">需要在 TouchAD 桌面程序中运行</h1>
        <p className="text-sm text-muted-foreground">
          当前页面没有检测到 TouchAD 运行时，无法连接后端服务。请使用桌面程序打开，开发时运行 <code className="font-mono">bun run dev</code>。
        </p>
      </div>
    </div>
  );
}
