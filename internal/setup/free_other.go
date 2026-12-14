//go:build !unix

package setup

func freeGB(string) int { return 0 }
