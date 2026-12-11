//go:build unix

package bench

import "syscall"

func usage() Resources {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return Resources{}
	}
	tv := func(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)/1e6 }
	return Resources{UserCPUSeconds: round(tv(ru.Utime)), SysCPUSeconds: round(tv(ru.Stime)), MaxRSSMB: round(float64(ru.Maxrss) / 1024)}
}
