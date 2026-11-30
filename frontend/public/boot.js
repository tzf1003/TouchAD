/*
 * 首屏前同步执行（<head> 里的外部脚本，CSP 不允许内联脚本）：
 * 按本地缓存的主题偏好或系统配色给 <html> 加 .dark，避免先亮后暗的闪烁。
 * 权威来源仍是后端设置（ui.theme），React 挂载后由 ThemeProvider/PreferencesSync 接管；
 * 键名与 src/lib/theme.tsx 的 THEME_STORAGE_KEY 一致（有测试守护）。
 */
(function () {
  var pref = "system";
  try {
    var v = window.localStorage.getItem("touchad.theme");
    if (v === "light" || v === "dark" || v === "system") pref = v;
  } catch (e) {
    // 存储不可用：跟随系统
  }
  var dark = pref === "dark" || (pref === "system" && typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  var root = document.documentElement;
  root.classList.toggle("dark", dark);
  root.style.colorScheme = dark ? "dark" : "light";
})();
