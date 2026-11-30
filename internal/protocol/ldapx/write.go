package ldapx

import (
	"context"
	"errors"
	"fmt"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// ModOp 是修改操作类型。
type ModOp string

// 修改操作。
const (
	ModAdd     ModOp = "add"     // 追加值（属性不存在则创建）
	ModReplace ModOp = "replace" // 以给定值整体替换（值为空 = 删除该属性）
	ModDelete  ModOp = "delete"  // 删除给定值；值为空 = 删除整个属性
)

// OIDTreeDelete 是 LDAP_SERVER_TREE_DELETE_OID：一次请求删除条目及其全部子树（AD 与 Samba 均支持）。
const OIDTreeDelete = "1.2.840.113556.1.4.805"

// Change 是 Modify 的一项修改。Vals 是原始值（二进制值按原字节放进 Go 字符串）。
type Change struct {
	Op   ModOp
	Attr string
	Vals []string
}

// NewAttr 是 Add 的一个属性。
type NewAttr struct {
	Name string
	Vals []string
}

// CodeWriteOutcomeUnknown 表示写请求发出后连接中断或被取消：不知道目录是否已应用。调用方不得盲目重试，应先读回核对。
const CodeWriteOutcomeUnknown = "ldap.write.outcome_unknown"

// passwordAttrs 是只允许经「专门的改密流程」写入的属性（口令类）。
// ldapx 层只负责「必须在已加密连接上」这一条（RejectPlainUnicodePwd）；是否开放给通用写入由服务层决定。
func isUnicodePwd(attr string) bool {
	base, _, _ := strings.Cut(strings.TrimSpace(attr), ";")
	return strings.EqualFold(base, "unicodePwd")
}

func (c *conn) guardPwd(attrs []string) error {
	return RejectPlainUnicodePwd(c.secure, attrs)
}

func (c *conn) write(ctx context.Context, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ch := make(chan error, 1)
	go func() { ch <- fn() }()
	select {
	case err := <-ch:
		if err != nil && ctx.Err() != nil && !isResult(err) {
			return unknownOutcome(ctx.Err())
		}
		return err
	case <-ctx.Done():
		// 请求可能已被服务器应用：结果未知，由调用方读回核对。
		return unknownOutcome(ctx.Err())
	}
}

// isResult 报告 err 是否是服务器返回的明确结果（成功之外的业务性拒绝）。
func isResult(err error) bool {
	var le *goldap.Error
	return errors.As(err, &le) && le.ResultCode != goldap.ErrorNetwork && le.ResultCode != goldap.ErrorUnexpectedResponse
}

func unknownOutcome(cause error) error {
	return diag.New("write", CodeWriteOutcomeUnknown, "请求已发出但未收到结果，目录是否已应用未知", "先读取该条目核对当前状态，再决定是否重试", false, cause)
}

// WrapWriteConnErr 把「发出请求后」才出现的连接错误标为结果未知（调用方不应盲目重试）。
func WrapWriteConnErr(err error) error {
	if err != nil && IsConnError(err) {
		var d *diag.Error
		if errors.As(err, &d) && d.Code == CodeWriteOutcomeUnknown {
			return err
		}
		return unknownOutcome(err)
	}
	return err
}

// Add 新建条目。含 unicodePwd 时要求连接已加密。
func (c *conn) Add(ctx context.Context, dn string, attrs []NewAttr) error {
	names := make([]string, 0, len(attrs))
	for _, a := range attrs {
		names = append(names, a.Name)
	}
	if err := c.guardPwd(names); err != nil {
		return err
	}
	req := goldap.NewAddRequest(dn, nil)
	for _, a := range attrs {
		req.Attribute(a.Name, a.Vals)
	}
	return c.write(ctx, func() error { return c.lc.Add(req) })
}

// Modify 修改条目的属性。含 unicodePwd 时要求连接已加密。
func (c *conn) Modify(ctx context.Context, dn string, changes []Change) error {
	if len(changes) == 0 {
		return errors.New("ldapx: 没有要修改的内容")
	}
	names := make([]string, 0, len(changes))
	for _, ch := range changes {
		names = append(names, ch.Attr)
	}
	if err := c.guardPwd(names); err != nil {
		return err
	}
	req := goldap.NewModifyRequest(dn, nil)
	for _, ch := range changes {
		switch ch.Op {
		case ModAdd:
			req.Add(ch.Attr, ch.Vals)
		case ModReplace:
			req.Replace(ch.Attr, ch.Vals)
		case ModDelete:
			req.Delete(ch.Attr, ch.Vals)
		default:
			return fmt.Errorf("ldapx: 未知的修改操作 %q", ch.Op)
		}
	}
	return c.write(ctx, func() error { return c.lc.Modify(req) })
}

// Delete 删除叶子条目（有子条目时服务器返回 notAllowedOnNonLeaf）。
func (c *conn) Delete(ctx context.Context, dn string) error {
	return c.write(ctx, func() error { return c.lc.Del(goldap.NewDelRequest(dn, nil)) })
}

// DeleteTree 用树删除控件一次删除条目及其全部子条目。控件标为 critical：服务器不支持时报错，而不是退化成普通删除。
func (c *conn) DeleteTree(ctx context.Context, dn string) error {
	ctl := goldap.NewControlString(OIDTreeDelete, true, "")
	return c.write(ctx, func() error { return c.lc.Del(goldap.NewDelRequest(dn, []goldap.Control{ctl})) })
}

// ModifyDN 改名（newRDN 非空）和/或移动（newSuperior 非空）。deleteOldRDN 为 true 时删除旧 RDN 值。
func (c *conn) ModifyDN(ctx context.Context, dn, newRDN, newSuperior string, deleteOldRDN bool) error {
	if newRDN == "" {
		return errors.New("ldapx: ModifyDN 需要新的 RDN（仅移动时也要给出原 RDN）")
	}
	req := goldap.NewModifyDNRequest(dn, newRDN, deleteOldRDN, newSuperior)
	return c.write(ctx, func() error { return c.lc.ModifyDN(req) })
}
