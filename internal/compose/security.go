package compose

import (
	"fmt"
	"path"
	"strings"
)

// validateHostAccess reports one error per host-widening key a service sets.
func validateHostAccess(f *File) []error {
	var errs []error
	for _, name := range sortedServiceNames(f) {
		svc := f.Services[name]
		for _, msg := range hostAccessViolations(svc.HostAccess) {
			errs = append(errs, fmt.Errorf("service %q: %s", name, msg))
		}
		for _, v := range svc.Volumes {
			if v.HostPath == "" || !isDockerSocket(v.HostPath) {
				continue
			}
			errs = append(errs, fmt.Errorf("service %q: mounting the Docker socket (%s) is never allowed: it grants root on the host", name, v.HostPath))
		}
	}
	return errs
}

const dockerAPISocketPath = "/var/run/docker.sock"

func isStandardDockerSocket(hostPath string) bool {
	p := path.Clean(hostPath)
	return p == "/var/run/docker.sock" || p == "/run/docker.sock"
}

func isDockerSocket(hostPath string) bool {
	base := path.Base(strings.TrimRight(hostPath, "/"))
	return base == "docker.sock" || base == "podman.sock" || base == "containerd.sock"
}

func hostAccessViolations(h HostAccess) []string {
	var out []string
	if h.Privileged {
		out = append(out, "privileged: true is not allowed")
	}
	switch strings.ToLower(strings.TrimSpace(h.NetworkMode)) {
	case "host":
		out = append(out, "network_mode: host is not allowed; publish a port or add a domain instead")
	case "none", "", "bridge":
	default:
		out = append(out, fmt.Sprintf("network_mode: %q is not supported; every service already shares the app network", h.NetworkMode))
	}
	for _, ns := range []struct{ key, value, rule string }{
		{"pid", h.Pid, "host PID"},
		{"ipc", h.Ipc, "host IPC"},
		{"uts", h.Uts, "host UTS"},
		{"userns_mode", h.UsernsMode, "host userns"},
		{"cgroup", h.Cgroup, "host cgroupns"},
	} {
		if strings.EqualFold(strings.TrimSpace(ns.value), "host") {
			out = append(out, fmt.Sprintf("%s: host shares a host namespace and is not allowed", ns.key))
		}
	}
	if len(h.CapAdd) > 0 {
		denied := undeclaredCaps(h.CapAdd)
		if len(denied) > 0 {
			out = append(out, fmt.Sprintf("cap_add: %s is not allowed", strings.Join(denied, ", ")))
		}
	}
	out = append(out, deviceViolations(h.Devices)...)
	for _, opt := range h.SecurityOpt {
		if weakensSecurity(opt) {
			out = append(out, fmt.Sprintf("security_opt: %q weakens container isolation and is not allowed", opt))
		}
	}
	if len(h.VolumesFrom) > 0 {
		out = append(out, "volumes_from: is not allowed; declare a named volume on both services instead")
	}
	return out
}

func DevicePaths(devs []any) []string {
	var out []string
	for _, d := range devs {
		s, ok := d.(string)
		if !ok {
			continue
		}
		parts := strings.SplitN(s, ":", 3)
		if len(parts) > 1 && parts[1] != "" && parts[1] != parts[0] {
			continue
		}
		if len(parts) > 2 && strings.Trim(parts[2], "rwm") != "" {
			continue
		}
		out = append(out, parts[0])
	}
	return out
}

func deviceViolations(devs []any) []string {
	if len(devs) == 0 {
		return nil
	}
	var out []string
	paths := DevicePaths(devs)
	if len(paths) != len(devs) {
		out = append(out, "devices: only plain host paths without a remap are supported")
	}
	for _, p := range paths {
		if !grantableDevice(p) {
			out = append(out, fmt.Sprintf("devices: %s is not on the device allowlist (/dev/dri, /dev/ttyUSB*, /dev/ttyACM*, /dev/video*)", p))
		}
	}
	return out
}

func grantableDevice(p string) bool {
	if p == "/dev/dri" {
		return true
	}
	if strings.HasPrefix(p, "/dev/ttyUSB") ||
		strings.HasPrefix(p, "/dev/ttyACM") ||
		strings.HasPrefix(p, "/dev/video") {
		return true
	}
	return false
}

func weakensSecurity(opt string) bool {
	o := strings.ToLower(strings.TrimSpace(opt))
	return o != "no-new-privileges" && o != "no-new-privileges:true" && o != "no-new-privileges=true"
}

func ServiceHostViolations(h HostAccess, hostPaths []string) []string {
	out := hostAccessViolations(h)
	for _, p := range hostPaths {
		if isDockerSocket(p) {
			out = append(out, fmt.Sprintf("mounting the Docker socket (%s) is never allowed: it grants root on the host", p))
		}
	}
	return out
}

func undeclaredCaps(capAdd []string) []string {
	var out []string
	for _, c := range capAdd {
		n := normalizeCap(c)
		if !capInSet(n, grantableCaps) && !capInSet(n, reviewTierCaps) {
			out = append(out, c)
		}
	}
	return out
}

var grantableCaps = []string{
	"DAC_OVERRIDE",
	"FOWNER",
	"SYS_RESOURCE",
	"SYS_PTRACE",
	"NET_ADMIN",
	"NET_RAW",
	"CAP_DAC_READ_SEARCH",
}

var reviewTierCaps = []string{
	"SYS_MODULE",
	"SYS_RAWIO",
	"SYS_PACCT",
	"SYS_NICE",
	"SYS_TIME",
	"SYS_TTY_CONFIG",
	"SYSLOG",
	"WAKE_ALARM",
	"BLOCK_SUSPEND",
	"AUDIT_READ",
	"AUDIT_WRITE",
	"AUDIT_CONTROL",
	"SETFCAP",
	"MAC_OVERRIDE",
	"MAC_ADMIN",
}

func normalizeCap(c string) string {
	c = strings.ToUpper(strings.TrimSpace(c))
	c = strings.TrimPrefix(c, "CAP_")
	return c
}

func capInSet(c string, set []string) bool {
	for _, s := range set {
		if normalizeCap(s) == c {
			return true
		}
	}
	return false
}
