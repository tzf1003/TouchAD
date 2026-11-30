import { ObjectsPage } from "./objects/ObjectsPage";

/** 目录里的计算机账户；这里不探测在线状态（在线设备属于 Phase 3 的资产台账）。 */
export function Computers() {
  return <ObjectsPage kind="computer" />;
}
