package main

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Poll also wakes up on terminal hangup. The bounded timeout allows a
// signal to finish cleanup without closing or changing stdin's flags.
func readLogKeys(ctx context.Context, in *os.File, keys chan<- byte) {
	fd := int(in.Fd())
	files := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var buf [128]byte
	for ctx.Err() == nil {
		n, err := unix.Poll(files, 75)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		if files[0].Revents&unix.POLLIN == 0 {
			return
		}
		n, err = unix.Read(fd, buf[:])
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil || n == 0 {
			return
		}
		for _, b := range buf[:n] {
			select {
			case <-ctx.Done():
				return
			case keys <- b:
			}
		}
	}
}
