package platform

import "github.com/tzf1003/touchad/internal/access"

// 原生确认框的语言。取值与设置项 ui.language 一致。
const (
	LangZH = "zh-CN"
	LangEN = "en"
)

// normalizeLang 只接受受支持的语言；未知取值返回 false，调用方保持原状。
func normalizeLang(lang string) (string, bool) {
	switch lang {
	case LangZH, LangEN:
		return lang, true
	}
	return "", false
}

// confirmText 是一种语言下确认框的全部固定文案。
// 来自目标环境的数据（目标 DN、摘要等）不翻译，原样（经 sanitize）显示。
type confirmText struct {
	title, cancel, confirm               string
	action, actor, risk, targets, digest string // 行标签（含冒号）
	targetsCount, targetsMore            string // Printf 模板：共 %d 项 / … 另有 %d 项
	auditNote                            string
	risks                                string // 风险项小节标题
	riskLow, riskMedium, riskHigh        string
}

var confirmTexts = map[string]confirmText{
	LangZH: {
		title: "确认高风险操作", cancel: "取消", confirm: "确认执行",
		action: "操作：", actor: "发起者：", risk: "风险等级：", targets: "目标：", digest: "内容摘要：",
		targetsCount: "共 %d 项", targetsMore: "… 另有 %d 项",
		auditNote: "此操作会被写入审计日志。", risks: "风险项：",
		riskLow:   "低", riskMedium: "中", riskHigh: "高",
	},
	LangEN: {
		title: "Confirm high-risk operation", cancel: "Cancel", confirm: "Confirm",
		action: "Action: ", actor: "Initiated by: ", risk: "Risk level: ", targets: "Targets: ", digest: "Content digest: ",
		targetsCount: "%d in total", targetsMore: "… and %d more",
		auditNote: "This operation will be recorded in the audit log.", risks: "Risk items: ",
		riskLow:   "Low", riskMedium: "Medium", riskHigh: "High",
	},
}

// textFor 返回语言对应的文案；未知语言回落到简体中文（与 ui.language 默认值一致）。
func textFor(lang string) confirmText {
	if t, ok := confirmTexts[lang]; ok {
		return t
	}
	return confirmTexts[LangZH]
}

func (t confirmText) riskName(r access.Risk) string {
	switch r {
	case access.RiskLow:
		return t.riskLow
	case access.RiskMedium:
		return t.riskMedium
	case access.RiskHigh:
		return t.riskHigh
	}
	return string(r)
}

// summaryFor 选择确认框主文案：英文且服务提供了 SummaryEN 时用英文，否则用中文 Summary
// （审计里记录的始终是中文 Summary，与界面语言无关）。
func summaryFor(lang string, req access.ConfirmRequest) string {
	if lang == LangEN && req.SummaryEN != "" {
		return req.SummaryEN
	}
	return req.Summary
}

// risksFor 选择确认框列出的风险项：英文且 RisksEN 与 Risks 条数一致时用英文，否则用中文。
// 回退的原则是「宁可语言不对，也不少一条」。
func risksFor(lang string, req access.ConfirmRequest) []string {
	if lang == LangEN && len(req.RisksEN) == len(req.Risks) {
		return req.RisksEN
	}
	return req.Risks
}
