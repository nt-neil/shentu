//go:build !linux

package main

import "errors"

// confineFirst: `shentu --confine` is for Linux with OpenRC (confine_linux.go).
func confineFirst(args []string) ([]string, error) {
	if len(args) > 0 && args[0] == "--confine" {
		return nil, errors.New("shentu --confine is for Linux hosts where OpenRC runs Shentu's services")
	}
	return args, nil
}
