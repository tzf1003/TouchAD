// Command touchad 是 TouchAD 桌面应用入口。
//
// App.Run 之前只做绑定与装配（`mygo generate` 会运行到 App.Run 为止），不得有副作用。
package main

import (
	"context"
	"log"
	"log/slog"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/app"
	"github.com/tzf1003/touchad/internal/platform"
)

func main() {
	mygo.App.SetName("TouchAD")

	a := app.New(platform.Env{}, slog.Default())
	mygo.Bind(a.Bindings()...)

	mygo.App.WhenReady(func() {
		if err := a.Start(context.Background()); err != nil {
			log.Fatalf("启动失败: %v", err)
		}
		platform.OpenMainWindow()
	})
	mygo.App.OnWillQuit(func(*mygo.QuitEvent) { _ = a.Close() })

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
