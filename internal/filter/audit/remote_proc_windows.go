//go:build windows

package audit

import (
	"os"
	"os/exec"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type isolatedProcessControls struct {
	attachAfterStart func()
	killGroup        func() error
	cleanup          func()
}

func prepareIsolatedCommand(cmd *exec.Cmd) *isolatedProcessControls {
	cmd.WaitDelay = 2 * time.Second
	job, err := windows.CreateJobObject(nil, nil)
	if err == nil && job != 0 {
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, setErr := windows.SetInformationJobObject(
			job,
			windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)),
			uint32(unsafe.Sizeof(info)),
		); setErr != nil {
			_ = windows.CloseHandle(job)
			job = 0
		}
	}

	var mu sync.Mutex
	closed := false

	return &isolatedProcessControls{
		attachAfterStart: func() {
			mu.Lock()
			defer mu.Unlock()
			if closed || job == 0 || cmd == nil || cmd.Process == nil {
				return
			}
			procHandle, openErr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
			if openErr == nil {
				_ = windows.AssignProcessToJobObject(job, procHandle)
				_ = windows.CloseHandle(procHandle)
			}
		},
		killGroup: func() error {
			mu.Lock()
			j := job
			isClosed := closed
			mu.Unlock()
			if !isClosed && j != 0 {
				_ = windows.TerminateJobObject(j, 1)
			}
			return terminateProcessGroup(cmd)
		},
		cleanup: func() {
			mu.Lock()
			defer mu.Unlock()
			if !closed && job != 0 {
				closed = true
				_ = windows.CloseHandle(job)
				job = 0
			}
		},
	}
}

func configureIsolatedProcessGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 2 * time.Second
}

func terminateProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return os.ErrProcessDone
	}
	return cmd.Process.Kill()
}
