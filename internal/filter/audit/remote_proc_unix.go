//go:build !windows

package audit

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

type isolatedProcessControls struct {
	attachAfterStart func()
	killGroup        func() error
	cleanup          func()
}

func prepareIsolatedCommand(cmd *exec.Cmd) *isolatedProcessControls {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	return &isolatedProcessControls{
		attachAfterStart: func() {},
		killGroup: func() error {
			return terminateProcessGroup(cmd)
		},
		cleanup: func() {},
	}
}

func configureIsolatedProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
}

func terminateProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return os.ErrProcessDone
	}
	err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}
