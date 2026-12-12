package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/xmg665/xoga/internal/diag"
)

// RunDiag implements `xoga diag [--save] [--gc] [--interval 60s] [addr]`:
// prints the memory summary of each running instance and optionally saves
// two heap/goroutine profiles some time apart for leak comparison.
func RunDiag(args []string) int {
	fs := flag.NewFlagSet("diag", flag.ContinueOnError)
	save := fs.Bool("save", false, "保存 heap / goroutine 快照（两次，间隔 --interval）用于对比")
	gc := fs.Bool("gc", false, "读取前先执行一次 GC")
	interval := fs.Duration("interval", 60*time.Second, "两次快照的间隔")
	dir := fs.String("dir", "", "快照目录（默认 /tmp/xoga-diag-时间）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	addrs := fs.Args()
	if len(addrs) == 0 {
		addrs = diag.Candidates()
	}

	var found []string
	for _, a := range addrs {
		s, err := diag.Fetch(a, *gc)
		if err != nil {
			if len(fs.Args()) > 0 {
				fmt.Fprintf(os.Stderr, "%s%s 无法连接: %v%s\n", ansiRed, a, err, ansiPlain)
			}
			continue
		}
		found = append(found, a)
		printDiagSummary(a, s)
	}
	if len(found) == 0 {
		fmt.Fprintf(os.Stderr, "%s没有找到运行中的诊断端口（默认 127.0.0.1:6060-6070）。检查 pprof_addr 是否为 off，或看启动日志里的 \"pprof enabled on\"。%s\n", ansiRed, ansiPlain)
		return 1
	}
	if !*save {
		fmt.Println("提示: xoga diag --save 会保存两次 heap/goroutine 快照，用 go tool pprof -base heap-1.pb.gz heap-2.pb.gz 对比增长。")
		return 0
	}

	outDir := *dir
	if outDir == "" {
		outDir = filepath.Join(os.TempDir(), "xoga-diag-"+time.Now().Format("20060102-150405"))
	}
	for round := 1; round <= 2; round++ {
		if round == 2 {
			fmt.Printf("等待 %s 后保存第二次快照...\n", *interval)
			time.Sleep(*interval)
		}
		for _, a := range found {
			sub := filepath.Join(outDir, sanitizeAddr(a))
			files, err := diag.SaveProfiles(a, sub, fmt.Sprint(round))
			for _, f := range files {
				fmt.Println("已保存:", f)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s%s 保存失败: %v%s\n", ansiRed, a, err, ansiPlain)
			}
			if round == 2 {
				if s, err := diag.Fetch(a, false); err == nil {
					printDiagSummary(a, s)
				}
			}
		}
	}
	fmt.Printf("快照目录: %s（反馈问题时把整个目录、协议类型、在线人数一起发出）\n", outDir)
	return 0
}

func sanitizeAddr(a string) string {
	out := []rune(a)
	for i, r := range out {
		if r == ':' || r == '/' || r == '[' || r == ']' {
			out[i] = '_'
		}
	}
	return string(out)
}

func printDiagSummary(addr string, s diag.Summary) {
	fmt.Printf("== %s  pid=%d  版本=%s  运行=%s\n", addr, s.PID, s.Version, (time.Duration(s.UptimeSec) * time.Second).String())
	if s.Config != "" {
		fmt.Printf("   配置: %s\n", s.Config)
	}
	fmt.Printf("   RSS=%s  Alloc(存活堆)=%s  HeapInuse=%s  HeapIdle=%s  HeapReleased=%s  Sys=%s\n",
		diag.HumanBytes(s.RSSBytes), diag.HumanBytes(s.Alloc), diag.HumanBytes(s.HeapInuse),
		diag.HumanBytes(s.HeapIdle), diag.HumanBytes(s.HeapReleased), diag.HumanBytes(s.Sys))
	fmt.Printf("   goroutines=%d  堆对象=%d  栈=%s  GC次数=%d  GC占CPU=%.2f%%  下次GC=%s\n",
		s.Goroutines, s.HeapObjects, diag.HumanBytes(s.StackInuse), s.NumGC, s.GCCPUPercent, diag.HumanBytes(s.NextGC))
}
