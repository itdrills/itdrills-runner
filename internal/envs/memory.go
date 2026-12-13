package envs

import (
	"bufio"
	"context"
	"errors"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// FreeMemoryGB estimates memory available for new machines. It stays on this machine: ITDrills
// only ever learns "fits" or a refusal reason.
func FreeMemoryGB() (float64, error) {
	switch runtime.GOOS {
	case "linux":
		return linuxAvailable("/proc/meminfo")
	case "darwin":
		// macOS' own estimate (percentage of memory available, as Activity Monitor's pressure uses);
		// vm_stat only as a fallback, it ignores memory the compressor can free.
		out, err := ExecRunner(context.Background(), "", "sysctl", "-n", "kern.memorystatus_level", "hw.memsize")
		if err == nil {
			if gb, err := darwinLevel(string(out)); err == nil {
				return gb, nil
			}
		}
		out, err = ExecRunner(context.Background(), "", "vm_stat")
		if err != nil {
			return 0, err
		}
		return darwinAvailable(string(out))
	}
	return 0, errors.New("free memory unknown on " + runtime.GOOS)
}

func linuxAvailable(path string) (float64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 2 && fields[0] == "MemAvailable:" {
			kb, err := strconv.ParseFloat(fields[1], 64)
			return kb / (1 << 20), err
		}
	}
	return 0, errors.New("MemAvailable missing")
}

var (
	pageSizeRE = regexp.MustCompile(`page size of (\d+) bytes`)
	pagesRE    = regexp.MustCompile(`^Pages (free|inactive|speculative|purgeable):\s+(\d+)\.`)
)

// darwinAvailable counts free, inactive, speculative and purgeable pages from vm_stat.
func darwinAvailable(vmStat string) (float64, error) {
	m := pageSizeRE.FindStringSubmatch(vmStat)
	if m == nil {
		return 0, errors.New("vm_stat: page size missing")
	}
	size, _ := strconv.ParseFloat(m[1], 64)
	var pages float64
	for _, line := range strings.Split(vmStat, "\n") {
		if p := pagesRE.FindStringSubmatch(strings.TrimSpace(line)); p != nil {
			n, _ := strconv.ParseFloat(p[2], 64)
			pages += n
		}
	}
	return pages * size / (1 << 30), nil
}

// darwinLevel parses "<percent>\n<bytes>\n" from sysctl.
func darwinLevel(out string) (float64, error) {
	f := strings.Fields(out)
	if len(f) != 2 {
		return 0, errors.New("sysctl: unexpected output")
	}
	pct, err1 := strconv.ParseFloat(f[0], 64)
	total, err2 := strconv.ParseFloat(f[1], 64)
	if err1 != nil || err2 != nil || pct < 0 || pct > 100 {
		return 0, errors.New("sysctl: unexpected output")
	}
	return pct / 100 * total / (1 << 30), nil
}
