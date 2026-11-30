package ipc

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestSystemNotReadyBeforeAttach(t *testing.T) {
	s := NewSystemService(NewMapper(nil, nil))
	if _, err := s.Info(context.Background()); !errors.Is(err, ErrNotReady) {
		t.Fatalf("装配前应返回 ErrNotReady: %v", err)
	}
	if _, err := s.Health(context.Background()); !errors.Is(err, ErrNotReady) {
		t.Fatalf("装配前应返回 ErrNotReady: %v", err)
	}
}

// 绑定类型的导出方法即页面可调用的全部接口，必须与文档化清单一致，避免装配入口等被意外暴露。
func TestSystemServiceExportedSurface(t *testing.T) {
	typ := reflect.TypeOf(&SystemService{})
	var got []string
	for i := 0; i < typ.NumMethod(); i++ {
		got = append(got, typ.Method(i).Name)
	}
	want := []string{"Health", "Info", "OpenExternal"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("导出方法 %v，期望 %v", got, want)
	}
}

func TestOpenExternalRejectsNonHTTP(t *testing.T) {
	s := NewSystemService(NewMapper(nil, nil))
	for _, u := range []string{"file:///etc/passwd", "javascript:alert(1)", "mygo://localhost/", "ms-msdt:/x", ""} {
		if err := s.OpenExternal(context.Background(), u); err == nil {
			t.Fatalf("%q 应被拒绝", u)
		}
	}
}
