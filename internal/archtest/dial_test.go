package archtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 拨号收口的结构性规则（PR-A1，计划 §3.5 与 §9.1）。
//
// 检查只用标准库：go list -export 取得各平台的导出数据，go/types 对模块包做类型检查，
// 因此别名导入、点导入与零值结构体字面量都在类型层面被识别，而不是靠文本搜索。
// 每条豁免都写明原因；豁免若已没有对应用法，TestDialPolicyRepo 会报告它失效。

const (
	dialAccessPkg   = modPath + "/internal/access"
	dialAddrPkg     = modPath + "/internal/dialaddr"
	dialNetprobePkg = modPath + "/internal/protocol/netprobe"
	dialKerbPkg     = modPath + "/internal/protocol/kerb"
	dialLdapxPkg    = modPath + "/internal/protocol/ldapx"
	dialSshxPkg     = modPath + "/internal/protocol/sshx"
	dialWinrmPkg    = modPath + "/internal/protocol/winrm"
)

// dialStructRoots：服务与应用层不得在结构字段或包级变量里持有 dialaddr.Addr（规则 f）。
var dialStructRoots = []string{
	modPath + "/internal/service",
	modPath + "/internal/app",
	modPath + "/internal/ipc",
}

// dialForbiddenImports：整包禁止导入（任何包都不允许）。
var dialForbiddenImports = map[string]string{
	"net/smtp":               "SMTP 客户端会直接拨号",
	"net/rpc":                "RPC 客户端会直接拨号",
	"net/rpc/jsonrpc":        "JSON-RPC 客户端会直接拨号",
	"log/syslog":             "syslog 会直接拨号",
	"golang.org/x/net/proxy": "代理拨号器绕过地址授权",
}

// dialSymbols：会打开网络连接、做名字解析或直接构造 HTTP/TLS 拨号的符号。
// 键格式见 dialSymKey：包路径.名字，方法为 包路径.接收者类型.方法名。
var dialSymbols = map[string]string{
	"net.Dial":                                              "直接拨号",
	"net.DialIP":                                            "直接拨号",
	"net.DialTCP":                                           "直接拨号",
	"net.DialUDP":                                           "直接拨号",
	"net.DialTimeout":                                       "直接拨号",
	"net.Dialer":                                            "拨号器类型",
	"net.Dialer.Dial":                                       "拨号器方法",
	"net.Dialer.DialContext":                                "拨号器方法",
	"net.ListenPacket":                                      "UDP 监听",
	"net.DefaultResolver":                                   "系统默认解析器",
	"net.Resolver":                                          "解析器类型",
	"net.ResolveTCPAddr":                                    "名字解析",
	"net.ResolveUDPAddr":                                    "名字解析",
	"net.ResolveIPAddr":                                     "名字解析",
	"crypto/tls.Dial":                                       "TLS 直接拨号",
	"crypto/tls.DialWithDialer":                             "TLS 直接拨号",
	"crypto/tls.Dialer":                                     "TLS 拨号器",
	"net/http.Transport":                                    "HTTP 传输可直接拨号",
	"net/http.Client":                                       "HTTP 客户端",
	"net/http.DefaultClient":                                "HTTP 客户端",
	"net/http.DefaultTransport":                             "HTTP 传输",
	"net/http.Get":                                          "HTTP 直接请求",
	"net/http.Head":                                         "HTTP 直接请求",
	"net/http.Post":                                         "HTTP 直接请求",
	"net/http.PostForm":                                     "HTTP 直接请求",
	"net/http.ProxyFromEnvironment":                         "读取系统代理会改变连接目标",
	"golang.org/x/crypto/ssh.Dial":                          "SSH 直接拨号",
	"golang.org/x/crypto/ssh.Client.Dial":                   "SSH 客户端转发拨号",
	"golang.org/x/crypto/ssh.Client.DialTCP":                "SSH 客户端转发拨号",
	"golang.org/x/crypto/ssh.Client.DialContext":            "SSH 客户端转发拨号",
	"golang.org/x/crypto/ssh.Client.Listen":                 "SSH 远端监听",
	"golang.org/x/crypto/ssh.Client.ListenTCP":              "SSH 远端监听",
	"golang.org/x/crypto/ssh.Client.ListenUnix":             "SSH 远端监听",
	"github.com/go-ldap/ldap/v3.Dial":                       "LDAP 直接拨号",
	"github.com/go-ldap/ldap/v3.DialURL":                    "LDAP 直接拨号",
	"github.com/go-ldap/ldap/v3.DialWithDialer":             "LDAP 直接拨号",
	"github.com/go-ldap/ldap/v3.DialWithTLSDialer":          "LDAP 直接拨号",
	"github.com/go-ldap/ldap/v3.DialWithTLSConfig":          "LDAP 直接拨号",
	"github.com/masterzen/winrm.ClientNTLM":                 "masterzen NTLM 连接器结构体字面量（自带拨号），只允许在 buildConn 装配",
	"github.com/masterzen/winrm.ClientKerberos":             "masterzen Kerberos 连接器结构体字面量（自带拨号），只允许在 buildConn 装配",
	"github.com/jcmturner/gokrb5/v8/spnego.SetSPNEGOHeader": "HTTP 头注入（SPNEGO）",
}

// dialDefaultDeny：这些第三方包里建立连接或认证上下文的导出构造函数（按前缀）默认禁止，只能经豁免项使用。
// 只列连接族，不列纯数据的请求与参数构造函数（如 winrm.NewParameters、winrm.NewOpenShellRequest），
// 否则无关代码也会被拦下；新增的连接族构造函数仍会被默认拦截。
var dialDefaultDeny = map[string][]string{
	"github.com/masterzen/winrm":            {"NewClient", "NewEncryption", "NewEndpoint"},
	"github.com/jcmturner/gokrb5/v8/client": {"NewWith", "NewFromCCache"},
	"github.com/jcmturner/gokrb5/v8/spnego": {"NewClient"},
	"github.com/go-ldap/ldap/v3/gssapi":     {"NewClient", "NewSSPIClient"},
	"github.com/go-ldap/ldap/v3":            {"Dial"},
	"golang.org/x/crypto/ssh":               {"Dial"},
}

// dialException：允许的用法。scope 取 "*"（包内任意位置）、顶层函数名或 "file:<文件名>"。
type dialException struct {
	pkg    string
	scope  string
	sym    string
	reason string
}

var dialExceptions = []dialException{
	// winrm HTTPS 传输（计划 §3.5.4）：DialContext 只经 netprobe.ConnectAddr 拨 t.Addr；URL 主机名只给 SNI 与 Host 头；Proxy 留空。
	{pkg: dialWinrmPkg, scope: "file:https.go", sym: "net/http.Transport",
		reason: "HTTPS 传输层；DialContext 只经 netprobe.ConnectAddr 拨已授权地址，Proxy 留空"},
	{pkg: dialWinrmPkg, scope: "file:https.go", sym: "net/http.Client",
		reason: "只包装上面的受控 Transport，不跟随到其他地址"},
	// winrm HTTP 模式（NTLM/Kerberos，计划 §3.5.5）：端点主机是 t.Addr 的 IP 字面量，只在 buildConn 装配。
	{pkg: dialWinrmPkg, scope: "buildConnWith", sym: "github.com/masterzen/winrm.NewEndpoint",
		reason: "端点数据，主机为 IP 字面量（t.Addr），不做名字解析"},
	{pkg: dialWinrmPkg, scope: "buildConnWith", sym: "github.com/masterzen/winrm.NewEncryptionWithSettings",
		reason: "HTTP 消息加密层，底层只连上面的 IP 字面量端点"},
	{pkg: dialWinrmPkg, scope: "buildConnWith", sym: "github.com/masterzen/winrm.NewClientWithParameters",
		reason: "HTTP 模式客户端，经 TransportDecorator 使用上面的 Transporter"},
	{pkg: dialWinrmPkg, scope: "buildConn", sym: "net/http.ProxyFromEnvironment",
		reason: "只读取以拒绝走代理，不用于拨号"},
	{pkg: dialNetprobePkg, scope: "dialTCP", sym: "net.Dialer",
		reason: "唯一的 TCP 拨号点；调用方的地址已经过 access 授权（ConnectAddr 只接受 dialaddr.Addr）"},
	{pkg: dialNetprobePkg, scope: "dialTCP", sym: "net.Dialer.DialContext",
		reason: "同上"},
	{pkg: dialKerbPkg, scope: "Login", sym: "github.com/jcmturner/gokrb5/v8/client.NewWithPassword",
		reason: "Kerberos 登录；krb5 配置只写 IP 字面量 KDC，并关闭 DNS 发现"},
	{pkg: dialAccessPkg, scope: "getResolver", sym: "net.DefaultResolver",
		reason: "未注入解析器时的缺省值；名字解析只经 Resolver 接口进行"},
	{pkg: dialLdapxPkg, scope: "file:sspi_windows.go", sym: "github.com/go-ldap/ldap/v3/gssapi.NewSSPIClient",
		reason: "Windows SSPI 上下文构造，不拨号；连接由 ConnectAddr 建立"},
	{pkg: dialLdapxPkg, scope: "file:sspi_windows.go", sym: "github.com/go-ldap/ldap/v3/gssapi.NewSSPIClientWithChannelBinding",
		reason: "同上"},
}

type dialUnit struct {
	path  string
	fset  *token.FileSet
	files []*ast.File
	names []string
	info  *types.Info
	pkg   *types.Package
}

type dialWorld struct {
	fset  *token.FileSet
	imp   types.Importer
	units []dialUnit
}

type dialListed struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Export     string
	Module     *struct{ Path string }
	Error      *struct{ Err string }
}

// dialLoadWorld 以指定 GOOS 列出全部依赖的导出数据，并对模块的非测试文件做类型检查。
func dialLoadWorld(t *testing.T, goos string) *dialWorld {
	t.Helper()
	args := []string{"list", "-e", "-deps", "-export", "-json", modPath + "/...", "net/smtp", "net/rpc", "log/syslog"}
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list (GOOS=%s): %v\n%s", goos, err, stderr.String())
	}
	export := map[string]string{}
	var mods []dialListed
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var p dialListed
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("解析 go list 输出：%v", err)
		}
		if p.Export != "" {
			export[p.ImportPath] = p.Export
		}
		if p.Module != nil && p.Module.Path == modPath {
			mods = append(mods, p)
		}
	}
	fset := token.NewFileSet()
	lookup := func(path string) (io.ReadCloser, error) {
		f, ok := export[path]
		if !ok {
			return nil, fmt.Errorf("没有 %s 的导出数据", path)
		}
		return os.Open(f)
	}
	w := &dialWorld{fset: fset, imp: importer.ForCompiler(fset, "gc", lookup)}
	for _, p := range mods {
		if p.Error != nil {
			t.Errorf("%s：%s", p.ImportPath, p.Error.Err)
			continue
		}
		var files []*ast.File
		for _, name := range p.GoFiles {
			f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, 0)
			if err != nil {
				t.Fatalf("解析 %s/%s：%v", p.ImportPath, name, err)
			}
			files = append(files, f)
		}
		w.units = append(w.units, w.typecheck(t, p.ImportPath, files, p.GoFiles))
	}
	return w
}

func (w *dialWorld) typecheck(t *testing.T, path string, files []*ast.File, names []string) dialUnit {
	t.Helper()
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Uses:  map[*ast.Ident]types.Object{},
	}
	var errs []error
	conf := types.Config{Importer: w.imp, Error: func(err error) { errs = append(errs, err) }}
	pkg, _ := conf.Check(path, w.fset, files, info)
	for _, e := range errs {
		t.Errorf("类型检查 %s：%v", path, e)
	}
	return dialUnit{path: path, fset: w.fset, files: files, names: names, info: info, pkg: pkg}
}

// dialSymKey 给出对象的稳定键：包路径.名字，方法为 包路径.接收者.方法。
func dialSymKey(obj types.Object) string {
	p := obj.Pkg().Path()
	if fn, ok := obj.(*types.Func); ok {
		if sig, _ := fn.Type().(*types.Signature); sig != nil && sig.Recv() != nil {
			if n := dialRecvName(sig.Recv().Type()); n != "" {
				return p + "." + n + "." + obj.Name()
			}
		}
	}
	return p + "." + obj.Name()
}

func dialRecvName(t types.Type) string {
	if pt, ok := t.(*types.Pointer); ok {
		t = pt.Elem()
	}
	if n, ok := t.(*types.Named); ok {
		return n.Obj().Name()
	}
	return ""
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// dialBad 判断一个被引用的对象是否属于拨号/解析/直接构造连接的符号。
func dialBad(obj types.Object, key string) (string, bool) {
	if why, ok := dialSymbols[key]; ok {
		return why, true
	}
	if strings.HasPrefix(key, "net.Lookup") || strings.HasPrefix(key, "net.Resolver.Lookup") {
		return "名字解析", true
	}
	if fn, ok := obj.(*types.Func); ok {
		if sig, _ := fn.Type().(*types.Signature); sig != nil && sig.Recv() == nil {
			if obj.Exported() && hasAnyPrefix(obj.Name(), dialDefaultDeny[obj.Pkg().Path()]) {
				return "未列入豁免的拨号或认证构造函数", true
			}
		}
	}
	return "", false
}

// dialMatch 返回命中的豁免项下标，未命中返回 -1。
func dialMatch(exc []dialException, pkg, scope, file, key string) int {
	for i, e := range exc {
		if e.pkg == pkg && e.sym == key && (e.scope == "*" || e.scope == scope || e.scope == "file:"+file) {
			return i
		}
	}
	return -1
}

func dialDeclScope(d ast.Decl) string {
	if fd, ok := d.(*ast.FuncDecl); ok {
		return fd.Name.Name
	}
	return ""
}

// dialCheck 检查一个包的导入与符号用法，返回违规描述。used 非 nil 时记录命中的豁免。
func dialCheck(u dialUnit, exc []dialException, used map[int]bool) []string {
	var out []string
	at := func(pos token.Pos, file, msg string) {
		out = append(out, fmt.Sprintf("%s/%s:%d %s", u.path, file, u.fset.Position(pos).Line, msg))
	}
	for i, f := range u.files {
		file := u.names[i]
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if why, ok := dialForbiddenImports[p]; ok {
				at(imp.Pos(), file, fmt.Sprintf("导入 %s：%s", p, why))
			}
			if dialInTree(p, "github.com/masterzen/winrm") && u.path != dialWinrmPkg {
				at(imp.Pos(), file, "导入 github.com/masterzen/winrm 只允许在 internal/protocol/winrm 中")
			}
		}
		for _, decl := range f.Decls {
			scope := dialDeclScope(decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				obj := u.info.Uses[id]
				if obj == nil || obj.Pkg() == nil {
					return true
				}
				key := dialSymKey(obj)
				if key == dialAddrPkg+".Authorized" && u.path != dialAccessPkg {
					at(id.Pos(), file, "dialaddr.Authorized 只允许在 internal/access 的非测试文件中调用")
					return true
				}
				why, bad := dialBad(obj, key)
				if !bad {
					return true
				}
				if j := dialMatch(exc, u.path, scope, file, key); j >= 0 {
					if used != nil {
						used[j] = true
					}
					return true
				}
				at(id.Pos(), file, key+"："+why)
				return true
			})
		}
	}
	return out
}

func dialInTree(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

func dialInStructRoot(path string) bool {
	for _, r := range dialStructRoots {
		if dialInTree(path, r) {
			return true
		}
	}
	return false
}

// dialReach 判断类型是否直接或嵌套地持有 dialaddr.Addr。
// 模块内的命名类型会展开其底层结构（例如 ldapx.Endpoint 的 Addr 字段）；标准库与第三方类型不展开。
func dialReach(t types.Type, seen map[types.Type]bool) bool {
	if t == nil || seen[t] {
		return false
	}
	seen[t] = true
	switch x := t.(type) {
	case *types.Named:
		o := x.Obj()
		if o.Pkg() == nil {
			return false
		}
		if o.Pkg().Path() == dialAddrPkg && o.Name() == "Addr" {
			return true
		}
		if dialInTree(o.Pkg().Path(), modPath) {
			return dialReach(x.Underlying(), seen)
		}
	case *types.Pointer:
		return dialReach(x.Elem(), seen)
	case *types.Slice:
		return dialReach(x.Elem(), seen)
	case *types.Array:
		return dialReach(x.Elem(), seen)
	case *types.Chan:
		return dialReach(x.Elem(), seen)
	case *types.Map:
		return dialReach(x.Key(), seen) || dialReach(x.Elem(), seen)
	case *types.Struct:
		for i := 0; i < x.NumFields(); i++ {
			if dialReach(x.Field(i).Type(), seen) {
				return true
			}
		}
	}
	return false
}

// dialStructCheck 规则 f：服务、应用与 IPC 层的包级变量与结构字段不得持有 dialaddr.Addr。
func dialStructCheck(u dialUnit) []string {
	if !dialInStructRoot(u.path) {
		return nil
	}
	var out []string
	sc := u.pkg.Scope()
	for _, n := range sc.Names() {
		if v, ok := sc.Lookup(n).(*types.Var); ok && dialReach(v.Type(), map[types.Type]bool{}) {
			out = append(out, u.path+": 包级变量 "+n+" 持有 dialaddr.Addr（直接或嵌套）")
		}
	}
	for i, f := range u.files {
		file := u.names[i]
		ast.Inspect(f, func(n ast.Node) bool {
			st, ok := n.(*ast.StructType)
			if !ok {
				return true
			}
			for _, fld := range st.Fields.List {
				if dialReach(u.info.TypeOf(fld.Type), map[types.Type]bool{}) {
					out = append(out, fmt.Sprintf("%s/%s:%d 结构字段持有 dialaddr.Addr（直接或嵌套）",
						u.path, file, u.fset.Position(fld.Pos()).Line))
				}
			}
			return true
		})
	}
	return out
}

// dialAddrContract 规则 g：dialaddr 只导出 Addr 与 Authorized，Addr 无导出字段，
// 方法集固定为 IP、String、Valid，且只导入标准库。
func dialAddrContract(pkg *types.Package) []string {
	var out []string
	sc := pkg.Scope()
	for _, n := range sc.Names() {
		if obj := sc.Lookup(n); obj.Exported() && n != "Addr" && n != "Authorized" {
			out = append(out, "导出符号超出固定集合："+n)
		}
	}
	if _, ok := sc.Lookup("Authorized").(*types.Func); !ok {
		out = append(out, "缺少函数 Authorized")
	}
	addr, ok := sc.Lookup("Addr").(*types.TypeName)
	if !ok {
		return append(out, "缺少类型 Addr")
	}
	if st, ok := addr.Type().Underlying().(*types.Struct); ok {
		for i := 0; i < st.NumFields(); i++ {
			if st.Field(i).Exported() {
				out = append(out, "Addr 不得有导出字段："+st.Field(i).Name())
			}
		}
	}
	want := map[string]bool{"IP": true, "String": true, "Valid": true}
	for _, t := range []types.Type{addr.Type(), types.NewPointer(addr.Type())} {
		got := map[string]bool{}
		ms := types.NewMethodSet(t)
		for i := 0; i < ms.Len(); i++ {
			if m := ms.At(i).Obj(); m.Exported() {
				got[m.Name()] = true
				if !want[m.Name()] {
					out = append(out, "Addr 有超出固定集合的导出方法："+m.Name())
				}
			}
		}
		for name := range want {
			if !got[name] {
				out = append(out, "Addr 缺少方法 "+name)
			}
		}
	}
	for _, imp := range pkg.Imports() {
		if strings.Contains(strings.SplitN(imp.Path(), "/", 2)[0], ".") {
			out = append(out, "dialaddr 只允许导入标准库，实际导入："+imp.Path())
		}
	}
	return out
}

// dialStale 报告没有任何用法命中的豁免项（用法已删除时必须同步删除豁免）。
func dialStale(exc []dialException, used map[int]bool) []string {
	var out []string
	for i, e := range exc {
		if !used[i] {
			out = append(out, fmt.Sprintf("豁免项已失效，请删除：%s %s %s", e.pkg, e.scope, e.sym))
		}
	}
	return out
}

// TestDialPolicyRepo 对仓库在 linux 与 windows 两个平台做拨号收口检查（sspi_windows.go 只在 windows 编译）。
func TestDialPolicyRepo(t *testing.T) {
	used := map[int]bool{}
	for _, goos := range []string{"linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			w := dialLoadWorld(t, goos)
			if len(w.units) == 0 {
				t.Fatal("没有找到模块包")
			}
			for _, u := range w.units {
				for _, msg := range dialCheck(u, dialExceptions, used) {
					t.Error(msg)
				}
				for _, msg := range dialStructCheck(u) {
					t.Error(msg)
				}
				if u.path == dialAddrPkg {
					for _, msg := range dialAddrContract(u.pkg) {
						t.Error(msg)
					}
				}
			}
		})
	}
	for _, msg := range dialStale(dialExceptions, used) {
		t.Error(msg)
	}
}

// TestDialPolicyCatchesViolations 用植入的违规源码验证每条规则确实会报错，并验证合法用法不被误报。
func TestDialPolicyCatchesViolations(t *testing.T) {
	w := dialLoadWorld(t, "linux")
	const (
		svc = modPath + "/internal/service/planted"
		app = modPath + "/internal/app/planted"
	)
	cases := []struct {
		name, pkg, src, want string
	}{
		{name: "服务层调用 dialaddr.Authorized", pkg: svc, want: "dialaddr.Authorized 只允许在 internal/access",
			src: `package planted
import (
	"net/netip"
	"github.com/tzf1003/touchad/internal/dialaddr"
)
func f() dialaddr.Addr { return dialaddr.Authorized(netip.MustParseAddr("192.0.2.1")) }
`},
		{name: "协议包直接 net.Dial", pkg: modPath + "/internal/protocol/planted", want: "net.Dial：",
			src: `package planted
import "net"
func f() { _, _ = net.Dial("tcp", "192.0.2.1:389") }
`},
		{name: "非拨号层解析名字", pkg: svc, want: "net.LookupHost",
			src: `package planted
import "net"
func f() { _, _ = net.LookupHost("dc1.lab.test") }
`},
		{name: "别名导入的零值 Dialer", pkg: modPath + "/internal/protocol/planted", want: "net.Dialer：",
			src: `package planted
import n "net"
func f() {
	var d n.Dialer
	_, _ = d.Dial("tcp", "192.0.2.1:389")
}
`},
		{name: "tls.Dial", pkg: modPath + "/internal/protocol/planted", want: "crypto/tls.Dial",
			src: `package planted
import "crypto/tls"
func f() { _, _ = tls.Dial("tcp", "192.0.2.1:636", nil) }
`},
		{name: "零值 http.Transport", pkg: modPath + "/internal/protocol/planted", want: "net/http.Transport",
			src: `package planted
import "net/http"
var _ = &http.Transport{}
`},
		{name: "net.ResolveTCPAddr", pkg: modPath + "/internal/protocol/planted", want: "net.ResolveTCPAddr",
			src: `package planted
import "net"
func f() { _, _ = net.ResolveTCPAddr("tcp", "dc1.lab.test:389") }
`},
		{name: "access 之外的 net.Dial", pkg: dialAccessPkg, want: "net.Dial：",
			src: `package planted
import "net"
func f() { _, _ = net.Dial("tcp", "192.0.2.1:389") }
`},
		{name: "服务结构字段直接持有 Addr", pkg: svc, want: "结构字段持有 dialaddr.Addr",
			src: `package planted
import "github.com/tzf1003/touchad/internal/dialaddr"
type holder struct{ a dialaddr.Addr }
`},
		{name: "服务结构字段嵌套持有 Endpoint", pkg: svc, want: "结构字段持有 dialaddr.Addr",
			src: `package planted
import "github.com/tzf1003/touchad/internal/protocol/ldapx"
type holder struct{ ep ldapx.Endpoint }
`},
		{name: "服务包级变量持有 Addr", pkg: svc, want: "包级变量 last 持有 dialaddr.Addr",
			src: `package planted
import "github.com/tzf1003/touchad/internal/dialaddr"
var last dialaddr.Addr
`},
		{name: "应用层结构字段持有 Addr 切片", pkg: app, want: "结构字段持有 dialaddr.Addr",
			src: `package planted
import "github.com/tzf1003/touchad/internal/dialaddr"
type holder struct{ addrs map[string][]dialaddr.Addr }
`},
		{name: "masterzen 只允许在 protocol/winrm", pkg: app, want: "导入 github.com/masterzen/winrm 只允许",
			src: `package planted
import "github.com/masterzen/winrm"
var _ winrm.Parameters
`},
		{name: "未列入豁免的 winrm 构造函数", pkg: dialWinrmPkg, want: "winrm.NewClient：未列入豁免的拨号或认证构造函数",
			src: `package winrm
import mw "github.com/masterzen/winrm"
var _ = mw.NewClient
`},
		{name: "winrm 纯数据构造函数不误报", pkg: dialWinrmPkg, want: "",
			src: `package planted
import mw "github.com/masterzen/winrm"
var _ = mw.NewParameters
`},
		{name: "直接 net.DialTCP 被拦截", pkg: modPath + "/internal/protocol/planted", want: "net.DialTCP：",
			src: `package planted
import "net"
func f() { _, _ = net.DialTCP("tcp", nil, nil) }
`},
		{name: "masterzen NTLM 结构体字面量只能在 protocol/winrm 的豁免位置", pkg: svc, want: "winrm.ClientNTLM：",
			src: `package planted
import mw "github.com/masterzen/winrm"
var _ = mw.ClientNTLM{}
`},
		{name: "masterzen Kerberos 结构体字面量同样被拦截", pkg: svc, want: "winrm.ClientKerberos：",
			src: `package planted
import mw "github.com/masterzen/winrm"
var _ = mw.ClientKerberos{}
`},
		{name: "buildConn 之外装配 masterzen 端点被拦截", pkg: dialWinrmPkg, want: "winrm.NewEndpoint：未列入豁免",
			src: `package winrm
import mw "github.com/masterzen/winrm"
func other() { _ = mw.NewEndpoint("192.0.2.1", 5985, false, false, nil, nil, nil, 0) }
`},
		{name: "gokrb5 客户端构造函数只能在 kerb 中", pkg: svc, want: "client.NewWithPassword：未列入豁免",
			src: `package planted
import "github.com/jcmturner/gokrb5/v8/client"
var _ = client.NewWithPassword
`},
		{name: "*ssh.Client 的转发拨号", pkg: svc, want: "golang.org/x/crypto/ssh.Client.Dial：",
			src: `package planted
import "golang.org/x/crypto/ssh"
func f(c *ssh.Client) { _, _ = c.Dial("tcp", "192.0.2.1:22") }
`},
		{name: "禁止整包 net/smtp", pkg: modPath + "/internal/protocol/planted", want: "导入 net/smtp",
			src: `package planted
import "net/smtp"
var _ = smtp.Dial
`},
		{name: "dialaddr 导出了额外函数", pkg: dialAddrPkg, want: "导出符号超出固定集合：Parse",
			src: `package dialaddr
type Addr struct{ x int }
func Authorized(x int) Addr { return Addr{x} }
func Parse(s string) Addr { return Addr{} }
`},
		{name: "dialaddr.Addr 带导出字段", pkg: dialAddrPkg, want: "Addr 不得有导出字段：IP",
			src: `package dialaddr
type Addr struct{ IP int }
func Authorized(x int) Addr { return Addr{x} }
`},
		{name: "netprobe.dialTCP 的合法拨号不误报", pkg: dialNetprobePkg, want: "",
			src: `package netprobe
import (
	"context"
	"net"
	"time"
)
func dialTCP(ctx context.Context, hostPort string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", hostPort)
}
`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := w.parseOne(t, c.pkg, c.src)
			got := dialCheck(u, dialExceptions, nil)
			got = append(got, dialStructCheck(u)...)
			if u.path == dialAddrPkg {
				got = append(got, dialAddrContract(u.pkg)...)
			}
			joined := strings.Join(got, "\n")
			if c.want == "" {
				if len(got) > 0 {
					t.Errorf("合法用法被误报：\n%s", joined)
				}
				return
			}
			if !strings.Contains(joined, c.want) {
				t.Errorf("没有检出 %q，实际输出：\n%s", c.want, joined)
			}
		})
	}
}

// TestDialStaleEntryReported 验证失效豁免会被报告，命中的豁免不会。
func TestDialStaleEntryReported(t *testing.T) {
	exc := []dialException{{pkg: "p", scope: "f", sym: "net.Dial", reason: "测试"}}
	if got := dialStale(exc, map[int]bool{}); len(got) != 1 {
		t.Fatalf("未命中的豁免应报告一次，实际 %v", got)
	}
	if got := dialStale(exc, map[int]bool{0: true}); len(got) != 0 {
		t.Fatalf("已命中的豁免不应报告，实际 %v", got)
	}
}

func (w *dialWorld) parseOne(t *testing.T, path, src string) dialUnit {
	t.Helper()
	f, err := parser.ParseFile(w.fset, "planted.go", src, 0)
	if err != nil {
		t.Fatalf("植入源码解析失败：%v", err)
	}
	return w.typecheck(t, path, []*ast.File{f}, []string{"planted.go"})
}
