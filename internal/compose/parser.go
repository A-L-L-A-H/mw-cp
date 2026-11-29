package compose

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type File struct {
	Version        string
	Services       map[string]Service
	Networks       []string
	Volumes        map[string]VolumeConfig
	Configs        map[string]ConfigConfig
	Secrets        map[string]SecretConfig
	HasSecrets     bool
	HasConfigs     bool
	Unsupported    []UnsupportedKey
	InterpVars     map[string]string
	InterpWarnings []string
}

type Service struct {
	Image           string
	Build           *rawBuild
	Environment     Environment
	Ports           []Port
	Volumes         []Volume
	Labels          map[string]string
	Networks        Networks
	Restart         string
	Healthcheck     *Healthcheck
	DependsOn       DependsOn
	Command         Command
	Entrypoint      Command
	User            string
	WorkingDir      string
	PullPolicy      string
	Deploy          *Deploy
	Secrets         []any
	Configs         []any
	Profiles        []string
	MemLimit        yamlScalarString
	CPUs            yamlScalarString
	ShmSize         yamlScalarString
	Tmpfs           stringList
	Ulimits         map[string]Ulimit
	Init            *bool
	StopGracePeriod string
	ExtraHosts      hostList
	DNS             stringList
	Sysctls         sysctlMap
	CapDrop         []string
	PidsLimit       int
	Platform        string
	ReadOnly        bool
	HostAccess      HostAccess
	Strategy        string
	Node            string
	EnvFiles        []EnvFileRef
}

type rawFile struct {
	Version  string                `yaml:"version"`
	Services map[string]rawService `yaml:"services"`
	Networks map[string]struct{}   `yaml:"networks"`
	Volumes  map[string]rawConfig  `yaml:"volumes"`
	Configs  map[string]rawConfig  `yaml:"configs"`
	Secrets  map[string]rawConfig  `yaml:"secrets"`
}

type rawService struct {
	Image           string            `yaml:"image"`
	Build           *rawBuild         `yaml:"build"`
	Environment     Environment       `yaml:"environment"`
	Ports           []Port            `yaml:"ports"`
	Volumes         []Volume          `yaml:"volumes"`
	Labels          map[string]string `yaml:"labels"`
	Networks        Networks          `yaml:"networks"`
	Restart         string            `yaml:"restart"`
	Healthcheck     *Healthcheck      `yaml:"healthcheck"`
	DependsOn       DependsOn         `yaml:"depends_on"`
	Command         Command           `yaml:"command"`
	Entrypoint      Command           `yaml:"entrypoint"`
	User            string            `yaml:"user"`
	WorkingDir      string            `yaml:"working_dir"`
	PullPolicy      string            `yaml:"pull_policy"`
	Deploy          *Deploy           `yaml:"deploy"`
	Secrets         []any             `yaml:"secrets"`
	Configs         []any             `yaml:"configs"`
	Profiles        []string          `yaml:"profiles"`
	MemLimit        yamlScalarString  `yaml:"mem_limit"`
	CPUs            yamlScalarString  `yaml:"cpus"`
	ShmSize         yamlScalarString  `yaml:"shm_size"`
	Tmpfs           stringList        `yaml:"tmpfs"`
	Ulimits         map[string]Ulimit `yaml:"ulimits"`
	Init            *bool             `yaml:"init"`
	StopGracePeriod string            `yaml:"stop_grace_period"`
	ExtraHosts      hostList          `yaml:"extra_hosts"`
	DNS             stringList        `yaml:"dns"`
	Sysctls         sysctlMap         `yaml:"sysctls"`
	CapDrop         []string          `yaml:"cap_drop"`
	PidsLimit       int               `yaml:"pids_limit"`
	Platform        string            `yaml:"platform"`
	ReadOnly        bool              `yaml:"read_only"`
	HostAccess      HostAccess        `yaml:",inline"`
	Strategy        string            `yaml:"x-mw-strategy"`
	Node            string            `yaml:"x-mw-node"`
	EnvFiles        []EnvFileRef      `yaml:"-"`
}

type rawBuild struct {
	Context    string `yaml:"context"`
	Dockerfile string `yaml:"dockerfile"`
}

type rawConfig struct {
	Name       string            `yaml:"name"`
	External   bool              `yaml:"external"`
	Driver     string            `yaml:"driver"`
	DriverOpts map[string]string `yaml:"driver_opts"`
}

type VolumeConfig struct {
	Name       string
	External   bool
	Driver     string
	DriverOpts map[string]string
}

type ConfigConfig struct {
	Name       string
	External   bool
	Driver     string
	DriverOpts map[string]string
}

type SecretConfig struct {
	Name       string
	External   bool
	Driver     string
	DriverOpts map[string]string
}

type UnsupportedKey struct {
	Key  string
	Path string
}

type HostAccess struct {
	Privileged  bool     `yaml:"privileged"`
	NetworkMode string   `yaml:"network_mode"`
	Pid         string   `yaml:"pid"`
	Ipc         string   `yaml:"ipc"`
	Uts         string   `yaml:"uts"`
	UsernsMode  string   `yaml:"userns_mode"`
	Cgroup      string   `yaml:"cgroup"`
	CapAdd      []string `yaml:"cap_add"`
	Devices     []any    `yaml:"devices"`
	SecurityOpt []string `yaml:"security_opt"`
	VolumesFrom []string `yaml:"volumes_from"`
}

type Deploy struct {
	Resources struct {
		Limits deployLimits `yaml:"limits"`
	} `yaml:"resources"`
	Replicas int `yaml:"replicas"`
}

type deployLimits struct {
	CPUs   yamlScalarString `yaml:"cpus"`
	Memory yamlScalarString `yaml:"memory"`
}

type Healthcheck struct {
	Test        healthcheckTest `yaml:"test"`
	Interval    string          `yaml:"interval"`
	Timeout     string          `yaml:"timeout"`
	Retries     int             `yaml:"retries"`
	StartPeriod string          `yaml:"start_period"`
}

type healthcheckTest []string

func (t *healthcheckTest) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		*t = []string{"CMD-SHELL", node.Value}
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := node.Decode(&items); err != nil {
			return fmt.Errorf("healthcheck: test: %w", err)
		}
		*t = items
		return nil
	default:
		return fmt.Errorf("healthcheck: test: must be a string or a list")
	}
}

type Environment map[string]string

func (e *Environment) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.MappingNode:
		var m map[string]string
		if err := node.Decode(&m); err != nil {
			return fmt.Errorf("environment: %w", err)
		}
		*e = m
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := node.Decode(&items); err != nil {
			return fmt.Errorf("environment: %w", err)
		}
		m := make(map[string]string, len(items))
		for _, item := range items {
			key, value, _ := strings.Cut(item, "=")
			m[key] = value
		}
		*e = m
		return nil
	default:
		return fmt.Errorf("environment: must be a mapping or a list of KEY=VALUE strings")
	}
}

type Networks []string

func (n *Networks) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.SequenceNode:
		var items []string
		if err := node.Decode(&items); err != nil {
			return fmt.Errorf("networks: %w", err)
		}
		*n = items
		return nil
	case yaml.MappingNode:
		names := make([]string, 0, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			names = append(names, node.Content[i].Value)
		}
		*n = names
		return nil
	default:
		return fmt.Errorf("networks: must be a list or map of network names")
	}
}

type DependsOn []string

func (d *DependsOn) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.SequenceNode:
		var items []string
		if err := node.Decode(&items); err != nil {
			return fmt.Errorf("depends_on: %w", err)
		}
		*d = items
		return nil
	case yaml.MappingNode:
		names := make([]string, 0, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			names = append(names, node.Content[i].Value)
		}
		*d = names
		return nil
	default:
		return fmt.Errorf("depends_on: must be a list or map of service names")
	}
}

type Port struct {
	HostPort      int
	ContainerPort int
	Protocol      string
}

func (p *Port) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		return p.parsePortShortForm(node.Value)
	case yaml.MappingNode:
		return p.parsePortLongForm(node)
	default:
		return fmt.Errorf("ports: entry must be a string (short form) or a mapping (long form)")
	}
}

func (p *Port) parsePortShortForm(raw string) error {
	body, proto, hasProto := strings.Cut(raw, "/")
	if hasProto {
		normalized, err := portProtocol(proto)
		if err != nil {
			return fmt.Errorf("ports: %q: %w", raw, err)
		}
		p.Protocol = normalized
	}
	parts := strings.Split(body, ":")
	switch len(parts) {
	case 1:
		port, err := parsePort(parts[0])
		if err != nil {
			return fmt.Errorf("ports: %w", err)
		}
		p.ContainerPort = port
		return nil
	case 2:
		host, err := parsePort(parts[0])
		if err != nil {
			return fmt.Errorf("ports: host port: %w", err)
		}
		container, err := parsePort(parts[1])
		if err != nil {
			return fmt.Errorf("ports: container port: %w", err)
		}
		p.HostPort = host
		p.ContainerPort = container
		return nil
	default:
		return fmt.Errorf("ports: %q: an IP-bound form (\"ip:host:container\") is not supported", raw)
	}
}

type rawLongPort struct {
	Target    yamlScalarString `yaml:"target"`
	Published yamlScalarString `yaml:"published"`
	Protocol  string           `yaml:"protocol"`
	Mode      string           `yaml:"mode"`
}

func (p *Port) parsePortLongForm(node *yaml.Node) error {
	var raw rawLongPort
	if err := node.Decode(&raw); err != nil {
		return fmt.Errorf("ports: %w", err)
	}
	if raw.Target == "" {
		return fmt.Errorf("ports: target is required")
	}
	target, err := parsePort(string(raw.Target))
	if err != nil {
		return fmt.Errorf("ports: target: %w", err)
	}
	proto, err := portProtocol(raw.Protocol)
	if err != nil {
		return fmt.Errorf("ports: target %d: %w", target, err)
	}
	p.Protocol = proto
	p.ContainerPort = target
	if raw.Published == "" {
		return nil
	}
	if strings.Contains(string(raw.Published), "-") {
		return fmt.Errorf("ports: target %d: a published port range is not supported, publish a single port", target)
	}
	host, err := parsePort(string(raw.Published))
	if err != nil {
		return fmt.Errorf("ports: target %d: published: %w", target, err)
	}
	p.HostPort = host
	return nil
}

type yamlScalarString string

func (s *yamlScalarString) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("must be a string or a number")
	}
	*s = yamlScalarString(node.Value)
	return nil
}

func portProtocol(raw string) (string, error) {
	switch strings.ToLower(raw) {
	case "", "tcp":
		return "", nil
	case "udp":
		return "udp", nil
	default:
		return "", fmt.Errorf("protocol %q is not supported, use tcp or udp", raw)
	}
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a valid port number", s)
	}
	if n <= 0 || n > 65535 {
		return 0, fmt.Errorf("%q is out of range for a port number", s)
	}
	return n, nil
}

type Volume struct {
	Name          string
	HostPath      string
	ContainerPath string
	ReadOnly      bool
}

func (v *Volume) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		return v.parseVolumeShortForm(node.Value)
	case yaml.MappingNode:
		return v.parseVolumeLongForm(node)
	default:
		return fmt.Errorf("volumes: entry must be a string (short form) or a mapping (long form)")
	}
}

func (v *Volume) parseVolumeShortForm(raw string) error {
	parts := strings.SplitN(raw, ":", 3)
	if len(parts) < 2 {
		return fmt.Errorf("volumes: %q must be \"name:/path\"", raw)
	}
	left, path := parts[0], parts[1]
	if strings.HasPrefix(left, ".") {
		return fmt.Errorf("volumes: %q: relative bind-mount paths are not supported, use an absolute path", raw)
	}
	if strings.HasPrefix(left, "/") {
		v.HostPath = left
	} else {
		v.Name = left
	}
	v.ContainerPath = path
	if len(parts) == 3 {
		v.ReadOnly = parts[2] == "ro"
	}
	return nil
}

type rawLongVolume struct {
	Type     string `yaml:"type"`
	Source   string `yaml:"source"`
	Target   string `yaml:"target"`
	ReadOnly bool   `yaml:"read_only"`
}

func (v *Volume) parseVolumeLongForm(node *yaml.Node) error {
	var raw rawLongVolume
	if err := node.Decode(&raw); err != nil {
		return fmt.Errorf("volumes: %w", err)
	}
	if raw.Target == "" {
		return fmt.Errorf("volumes: target is required")
	}
	switch raw.Type {
	case "", "volume":
		if raw.Source == "" {
			return fmt.Errorf("volumes: target %q must be a named volume (set source:) or use type: bind with an absolute source path", raw.Target)
		}
		if strings.HasPrefix(raw.Source, "/") || strings.HasPrefix(raw.Source, ".") {
			return fmt.Errorf("volumes: target %q: source %q looks like a path, set type: bind instead", raw.Target, raw.Source)
		}
		v.Name = raw.Source
	case "bind":
		if raw.Source == "" {
			return fmt.Errorf("volumes: target %q: type: bind requires source", raw.Target)
		}
		if strings.HasPrefix(raw.Source, ".") {
			return fmt.Errorf("volumes: target %q: relative bind-mount paths are not supported, use an absolute path", raw.Target)
		}
		if !strings.HasPrefix(raw.Source, "/") {
			return fmt.Errorf("volumes: target %q: type: bind requires an absolute source path", raw.Target)
		}
		v.HostPath = raw.Source
	default:
		return fmt.Errorf("volumes: target %q: type: %q is not supported, use \"volume\" or \"bind\"", raw.Target, raw.Type)
	}
	v.ContainerPath = raw.Target
	v.ReadOnly = raw.ReadOnly
	return nil
}

type Command []string

func (c *Command) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		*c = []string{"/bin/sh", "-c", node.Value}
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := node.Decode(&items); err != nil {
			return fmt.Errorf("command: %w", err)
		}
		*c = items
		return nil
	default:
		return fmt.Errorf("command: must be a string or a list")
	}
}

func (b *rawBuild) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		b.Context = node.Value
		return nil
	}
	var obj struct {
		Context    string `yaml:"context"`
		Dockerfile string `yaml:"dockerfile"`
	}
	if err := node.Decode(&obj); err != nil {
		return fmt.Errorf("build: %w", err)
	}
	b.Context, b.Dockerfile = obj.Context, obj.Dockerfile
	return nil
}

type stringList []string

func (s *stringList) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		*s = []string{node.Value}
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := node.Decode(&items); err != nil {
			return fmt.Errorf("%w", err)
		}
		*s = items
		return nil
	default:
		return fmt.Errorf("must be a string or a list")
	}
}

type hostList []string

func (h *hostList) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		*h = []string{node.Value}
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := node.Decode(&items); err != nil {
			return fmt.Errorf("%w", err)
		}
		*h = items
		return nil
	default:
		return fmt.Errorf("must be a string or a list")
	}
}

type sysctlMap map[string]string

func (s *sysctlMap) UnmarshalYAML(node *yaml.Node) error {
	var m map[string]string
	if err := node.Decode(&m); err != nil {
		return fmt.Errorf("sysctls: %w", err)
	}
	*s = m
	return nil
}

type Ulimit struct {
	Soft int `yaml:"soft"`
	Hard int `yaml:"hard"`
}

type EnvFileRef struct {
	Path     string `yaml:"path"`
	Required bool   `yaml:"required"`
}

func Parse(data []byte) (*File, error) {
	var raw rawFile
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("compose: parse: %w", err)
	}

	f := &File{
		Version:     raw.Version,
		Services:    make(map[string]Service, len(raw.Services)),
		HasSecrets:  len(raw.Secrets) > 0,
		HasConfigs:  len(raw.Configs) > 0,
		Unsupported: findUnsupported(data),
	}

	if len(raw.Networks) > 0 {
		f.Networks = make([]string, 0, len(raw.Networks))
		for name := range raw.Networks {
			f.Networks = append(f.Networks, name)
		}
		sort.Strings(f.Networks)
	}

	if len(raw.Volumes) > 0 {
		f.Volumes = make(map[string]VolumeConfig, len(raw.Volumes))
		for name, cfg := range raw.Volumes {
			f.Volumes[name] = VolumeConfig{
				Name:       cfg.Name,
				External:   cfg.External,
				Driver:     cfg.Driver,
				DriverOpts: cfg.DriverOpts,
			}
		}
	}

	if len(raw.Configs) > 0 {
		f.Configs = make(map[string]ConfigConfig, len(raw.Configs))
		for name, cfg := range raw.Configs {
			f.Configs[name] = ConfigConfig{
				Name:       cfg.Name,
				External:   cfg.External,
				Driver:     cfg.Driver,
				DriverOpts: cfg.DriverOpts,
			}
		}
	}

	if len(raw.Secrets) > 0 {
		f.Secrets = make(map[string]SecretConfig, len(raw.Secrets))
		for name, cfg := range raw.Secrets {
			f.Secrets[name] = SecretConfig{
				Name:       cfg.Name,
				External:   cfg.External,
				Driver:     cfg.Driver,
				DriverOpts: cfg.DriverOpts,
			}
		}
	}

	for name, svc := range raw.Services {
		f.Services[name] = Service(svc)
	}

	return f, nil
}

func (f *File) Validate() error {
	return f.validate(false)
}

func (f *File) ValidateForBuild() error {
	return f.validate(true)
}

func (f *File) validate(allowBuild bool) error {
	if len(f.Services) == 0 {
		return fmt.Errorf("compose: no services declared")
	}

	errs := validateComposeServices(f, allowBuild)
	errs = append(errs, validateComposeDependsOn(f)...)
	errs = append(errs, validateUnsupportedTopLevel(f)...)
	errs = append(errs, validateHostAccess(f)...)

	if len(errs) == 0 {
		return nil
	}
	return joinErrors(errs)
}

func validateUnsupportedTopLevel(f *File) []error {
	var errs []error
	if f.HasSecrets {
		errs = append(errs, fmt.Errorf("top-level secrets: is not supported; move the value into your app's own env vars or MW secrets instead"))
	}
	if f.HasConfigs {
		errs = append(errs, fmt.Errorf("top-level configs: is not supported; move the value into env vars, a baked-in file, or a named volume instead"))
	}
	for _, name := range sortedServiceNames(f) {
		svc := f.Services[name]
		if len(svc.Secrets) > 0 {
			errs = append(errs, fmt.Errorf("service %q: secrets: is not supported; move the value into env or MW secrets instead", name))
		}
		if len(svc.Configs) > 0 {
			errs = append(errs, fmt.Errorf("service %q: configs: is not supported; move the value into env, a baked-in file, or a named volume instead", name))
		}
	}
	return errs
}

func validateComposeServices(f *File, allowBuild bool) []error {
	var errs []error
	for _, name := range sortedServiceNames(f) {
		svc := f.Services[name]
		if svc.Build != nil && !allowBuild {
			errs = append(errs, fmt.Errorf("service %q: build: is not supported, declare a pre-built image: instead", name))
		}
		if svc.Image == "" && svc.Build == nil {
			errs = append(errs, fmt.Errorf("service %q: image is required", name))
		}
		for _, v := range svc.Volumes {
			if v.HostPath != "" {
				errs = append(errs, fmt.Errorf("service %q: bind-mount volume %q is not supported, use a named volume instead", name, v.ContainerPath))
			}
			if v.Name == "" {
				errs = append(errs, fmt.Errorf("service %q: volume mounted at %q must be a named volume (\"name:/path\") or an absolute bind-mount path", name, v.ContainerPath))
			}
		}
	}
	return errs
}

func validateComposeDependsOn(f *File) []error {
	var errs []error
	for _, name := range sortedServiceNames(f) {
		svc := f.Services[name]
		for _, dep := range svc.DependsOn {
			if dep == name {
				errs = append(errs, fmt.Errorf("service %q: depends_on must not reference itself", name))
				continue
			}
			if _, ok := f.Services[dep]; !ok {
				errs = append(errs, fmt.Errorf("service %q: depends_on references %q, which is not a service in this file", name, dep))
			}
		}
	}
	if len(errs) > 0 {
		return errs
	}
	if err := detectComposeDependsOnCycle(f); err != nil {
		return []error{err}
	}
	return nil
}

func detectComposeDependsOnCycle(f *File) error {
	const (
		visiting = 1
		done     = 2
	)
	state := make(map[string]int, len(f.Services))

	var visit func(name string, path []string) error
	visit = func(name string, path []string) error {
		switch state[name] {
		case done:
			return nil
		case visiting:
			return fmt.Errorf("depends_on cycle: %s -> %s", strings.Join(path, " -> "), name)
		}
		state[name] = visiting
		for _, dep := range f.Services[name].DependsOn {
			if err := visit(dep, append(path, name)); err != nil {
				return err
			}
		}
		state[name] = done
		return nil
	}

	for _, name := range sortedServiceNames(f) {
		if err := visit(name, nil); err != nil {
			return err
		}
	}
	return nil
}

func sortedServiceNames(f *File) []string {
	names := make([]string, 0, len(f.Services))
	for name := range f.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func joinErrors(errs []error) error {
	var b strings.Builder
	b.Grow(35 + len(errs)*40)
	b.WriteString(strconv.Itoa(len(errs)))
	b.WriteString(" service(s) failed validation:")
	for _, err := range errs {
		b.WriteString("\n  - ")
		b.WriteString(err.Error())
	}
	return errors.New(b.String())
}

func findUnsupported(data []byte) []UnsupportedKey {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil
	}
	var unsupported []UnsupportedKey
	knownTopLevel := map[string]bool{
		"version": true, "services": true, "networks": true,
		"volumes": true, "configs": true, "secrets": true,
		"x-mw-strategy": true, "x-mw-node": true,
	}
	for k := range raw {
		if !knownTopLevel[k] && !strings.HasPrefix(k, "x-") {
			unsupported = append(unsupported, UnsupportedKey{Key: k, Path: "root"})
		}
	}
	return unsupported
}

func (f *File) NormalizedServices() []NormalizedService {
	result := make([]NormalizedService, 0, len(f.Services))
	for _, name := range sortedServiceNames(f) {
		svc := f.Services[name]
		result = append(result, NormalizedService{
			Name:            name,
			Image:           svc.Image,
			Environment:     svc.Environment,
			Ports:           svc.Ports,
			Volumes:         svc.Volumes,
			Networks:        svc.Networks,
			Restart:         svc.Restart,
			Healthcheck:     svc.Healthcheck,
			DependsOn:       svc.DependsOn,
			Command:         svc.Command,
			Entrypoint:      svc.Entrypoint,
			User:            svc.User,
			WorkingDir:      svc.WorkingDir,
			PullPolicy:      svc.PullPolicy,
			Deploy:          svc.Deploy,
			Profiles:        svc.Profiles,
			MemLimit:        svc.MemLimit,
			CPUs:            svc.CPUs,
			ShmSize:         svc.ShmSize,
			Tmpfs:           svc.Tmpfs,
			Ulimits:         svc.Ulimits,
			Init:            svc.Init,
			StopGracePeriod: svc.StopGracePeriod,
			ExtraHosts:      svc.ExtraHosts,
			DNS:             svc.DNS,
			Sysctls:         svc.Sysctls,
			CapDrop:         svc.CapDrop,
			PidsLimit:       svc.PidsLimit,
			Platform:        svc.Platform,
			ReadOnly:        svc.ReadOnly,
			HostAccess:      svc.HostAccess,
			Strategy:        svc.Strategy,
			Node:            svc.Node,
			EnvFiles:        svc.EnvFiles,
		})
	}
	return result
}

type NormalizedService struct {
	Name            string
	Image           string
	Environment     Environment
	Ports           []Port
	Volumes         []Volume
	Networks        Networks
	Restart         string
	Healthcheck     *Healthcheck
	DependsOn       DependsOn
	Command         Command
	Entrypoint      Command
	User            string
	WorkingDir      string
	PullPolicy      string
	Deploy          *Deploy
	Profiles        []string
	MemLimit        yamlScalarString
	CPUs            yamlScalarString
	ShmSize         yamlScalarString
	Tmpfs           stringList
	Ulimits         map[string]Ulimit
	Init            *bool
	StopGracePeriod string
	ExtraHosts      hostList
	DNS             stringList
	Sysctls         sysctlMap
	CapDrop         []string
	PidsLimit       int
	Platform        string
	ReadOnly        bool
	HostAccess      HostAccess
	Strategy        string
	Node            string
	EnvFiles        []EnvFileRef
}
