// Package logpolicy defines process-wide limits, independent of any node.
package logpolicy

import (
	"fmt"
	"strconv"

	"gopkg.in/yaml.v3"
)

const (
	MiB           = 1 << 20
	EventsDir     = "/var/log/xboard-node/events"
	StateDir      = "/var/lib/xboard-node/log-bindings"
	DefaultConfig = "/etc/xboard-node/config.yml"
)

type History struct {
	Mode          string `yaml:"mode"`
	SegmentMiB    int    `yaml:"segment_mib"`
	Segments      int    `yaml:"segments"`
	RetentionDays int    `yaml:"retention_days"`
}
type Rotation struct {
	Mode    string `yaml:"mode"`
	FileMiB int    `yaml:"file_mib"`
	Files   int    `yaml:"files"`
}

func Defaults() (History, Rotation) {
	return History{"auto", 16, 4, 7}, Rotation{"auto", 10, 3}
}

// Decode checks scalar types before yaml.v3's usual coercions. Validate
// nested mappings too, since unknown keys in inline Config would be ignored.
func Decode(root *yaml.Node) (History, Rotation, error) {
	h, r := Defaults()
	var scan func(*yaml.Node, bool) error
	visited := make(map[*yaml.Node]bool)
	scan = func(n *yaml.Node, top bool) error {
		if n == nil || visited[n] {
			return nil
		}
		visited[n] = true
		if n.Kind == yaml.AliasNode {
			return scan(n.Alias, false)
		}
		if n.Kind != yaml.MappingNode {
			for _, v := range n.Content {
				if err := scan(v, false); err != nil {
					return err
				}
			}
			return nil
		}
		for i := 0; i < len(n.Content); i += 2 {
			name, v := n.Content[i].Value, n.Content[i+1]
			if name != "log_history" && name != "log_file_rotation" {
				if err := scan(v, false); err != nil {
					return err
				}
				continue
			}
			if !top {
				return fmt.Errorf("%s is only valid at the configuration root", name)
			}
			if v.Kind != yaml.MappingNode {
				return fmt.Errorf("%s must be a mapping", name)
			}
			for j := 0; j < len(v.Content); j += 2 {
				key, val := name+"."+v.Content[j].Value, v.Content[j+1]
				integer := func(dest *int, min, max int) error {
					num, err := strconv.ParseInt(val.Value, 10, 32)
					if val.ShortTag() != "!!int" || err != nil || num < int64(min) || num > int64(max) {
						return fmt.Errorf("%s must be an integer in %d..%d", key, min, max)
					}
					*dest = int(num)
					return nil
				}
				var err error
				switch key {
				case "log_history.mode":
					if val.ShortTag() != "!!str" || (val.Value != "on" && val.Value != "off" && val.Value != "auto") {
						return fmt.Errorf("%s must be auto, on or off", key)
					}
					h.Mode = val.Value
				case "log_history.segment_mib":
					err = integer(&h.SegmentMiB, 1, 64)
				case "log_history.segments":
					err = integer(&h.Segments, 2, 16)
				case "log_history.retention_days":
					err = integer(&h.RetentionDays, 1, 30)
				case "log_file_rotation.mode":
					if val.ShortTag() != "!!str" || (val.Value != "internal" && val.Value != "external" && val.Value != "auto") {
						return fmt.Errorf("%s must be auto, internal or external", key)
					}
					r.Mode = val.Value
				case "log_file_rotation.file_mib":
					err = integer(&r.FileMiB, 1, 64)
				case "log_file_rotation.files":
					err = integer(&r.Files, 2, 16)
				default:
					return fmt.Errorf("%s contains an unsupported field at line %d", name, val.Line)
				}
				if err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := scan(root, true); err != nil {
		return h, r, err
	}
	if h.Segments*h.SegmentMiB > 256 {
		return h, r, fmt.Errorf("log_history.segment_mib × log_history.segments exceeds 256 MiB")
	}
	if r.Files*r.FileMiB > 256 {
		return h, r, fmt.Errorf("log_file_rotation.file_mib × log_file_rotation.files exceeds 256 MiB")
	}
	return h, r, nil
}
