//go:build unix

package setup

import "golang.org/x/sys/unix"

// freeGB returns the free space for the user in the file system of path (0 if unknown).
func freeGB(path string) int {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0
	}
	return int(uint64(st.Bavail) * uint64(st.Bsize) >> 30)
}
