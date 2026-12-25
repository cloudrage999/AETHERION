package profile

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestPerfScript reads real `perf script` output (recorded with perf 6.8 and call graphs
// from a program that spends most of its time in fib and the rest in spin).
func TestPerfScript(t *testing.T) {
	raw, err := os.ReadFile("testdata/fib.perf-script.txt")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePerfScript(raw)
	if err != nil {
		t.Fatal(err)
	}
	s := p.Summarize(100)
	if p.Event != "task-clock" || s.Samples < 100 || s.Functions[0].Name != "spin" || s.Functions[0].SelfPct < 60 || s.Functions[1].Name != "fib" || s.Functions[1].SelfPct < 20 {
		t.Fatalf("summary: %+v", s.Functions[:3])
	}
	var spin, main bool
	for _, f := range s.Functions {
		spin = spin || (f.Name == "fib" && f.Total == f.Self)
		main = main || (f.Name == "main" && f.TotalPct > 90 && f.Self == 0)
	}
	if !spin || !main {
		t.Fatalf("functions: %+v", s.Functions)
	}
	if !strings.HasPrefix(s.Stacks[0].Stack, "h;") || !strings.HasSuffix(s.Stacks[0].Stack, ";main;spin") {
		t.Fatalf("stacks: %+v", s.Stacks[0])
	}
}

func TestFoldedAndCompare(t *testing.T) {
	before, err := ParseFolded([]byte("main;parse 30\nmain;render 70\n"))
	if err != nil {
		t.Fatal(err)
	}
	after, _ := ParseFolded([]byte("main;parse 60\nmain;render 40\n"))
	ch := Compare(before.Summarize(10), after.Summarize(10), 5)
	if len(ch) != 2 || ch[0].Name != "parse" || ch[0].DeltaPoint != 30 || ch[1].DeltaPoint != -30 {
		t.Fatalf("compare: %+v", ch)
	}
	if _, err := ParseFolded([]byte("main;x notanumber\n")); err == nil {
		t.Fatal("bad count accepted")
	}
	if _, err := ParsePerfScript([]byte("hello\n")); err == nil {
		t.Fatal("non-perf input accepted")
	}
	// Without call graphs the symbol is on the sample line.
	flat, err := ParsePerfScript([]byte("app  42 [000]  12.5:    250000 cpu-clock:  55d0c0 hot_loop+0x10 (/usr/bin/app)\napp  42 [000]  12.6:    250000 cpu-clock:  55d0c0 hot_loop+0x14 (/usr/bin/app)\n"))
	if err != nil || flat.Samples != 2 || flat.Summarize(5).Functions[0].Name != "hot_loop" {
		t.Fatalf("flat: %+v %v", flat, err)
	}
}

// TestLivePerf records a profile with Linux perf in a container and reads it.
func TestLivePerf(t *testing.T) {
	img := os.Getenv("AETHER_TEST_PERF_IMAGE")
	if img == "" {
		t.Skip("AETHER_TEST_PERF_IMAGE not set (scripts/test-targets.sh perf)")
	}
	prog := `int busy(long n){volatile long s=0; for(long i=0;i<n;i++) s+=i; return (int)s;} int main(){return busy(200000000)==1;}`
	out, err := exec.Command("docker", "run", "--rm", "--privileged", img, "sh", "-c",
		`P=$(ls /usr/lib/linux-tools/*/perf | head -1); echo '`+prog+`' > /tmp/b.c && gcc -O1 -fno-omit-frame-pointer -o /tmp/b /tmp/b.c && $P record -q -F 499 -g -o /tmp/p.data /tmp/b >/dev/null 2>&1; $P script -i /tmp/p.data 2>/dev/null`).Output()
	if err != nil {
		t.Fatalf("perf: %v", err)
	}
	p, err := ParsePerfScript(out)
	if err != nil {
		t.Fatal(err)
	}
	if f := p.Summarize(10).Functions[0]; f.Name != "busy" || f.SelfPct < 80 {
		t.Fatalf("hottest: %+v", f)
	}
}
