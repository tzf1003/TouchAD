import { isMyGo } from "mygo-runtime";

/** 是否运行在 TouchAD 桌面程序（MyGo 运行时）中；普通浏览器里为 false，界面显示错误态而不是假数据。 */
export function hasRuntime(): boolean {
  return isMyGo();
}
