package collect

import (
	"context"
	"fmt"
	"reflect"

	sddbus "github.com/coreos/go-systemd/v22/dbus"
)

// ConnectSystemd connects to systemd over the system D-Bus. Reading unit
// lists and properties does not require root.
func ConnectSystemd(ctx context.Context) (SystemdBus, error) {
	conn, err := sddbus.NewSystemConnectionContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("system bus: %w", err)
	}
	return &dbusSystemd{conn: conn}, nil
}

type dbusSystemd struct{ conn *sddbus.Conn }

func (b *dbusSystemd) Close() { b.conn.Close() }

func (b *dbusSystemd) ListUnits(ctx context.Context) ([]SystemdUnit, error) {
	rows, err := b.conn.ListUnitsContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("ListUnits: %w", err)
	}
	out := make([]SystemdUnit, 0, len(rows))
	for _, r := range rows {
		out = append(out, SystemdUnit{
			Name: r.Name, Description: r.Description,
			LoadState: r.LoadState, ActiveState: r.ActiveState, SubState: r.SubState,
		})
	}
	return out, nil
}

func (b *dbusSystemd) UnitDetails(ctx context.Context, u SystemdUnit) (SystemdUnitDetails, error) {
	var d SystemdUnitDetails
	p, err := b.conn.GetUnitPropertyContext(ctx, u.Name, "FragmentPath")
	if err != nil {
		return d, fmt.Errorf("%s FragmentPath: %w", u.Name, err)
	}
	d.FragmentPath, _ = p.Value.Value().(string)

	switch unitType(u.Name) {
	case "service":
		props, err := b.conn.GetUnitTypePropertiesContext(ctx, u.Name, "Service")
		if err != nil {
			return d, fmt.Errorf("%s Service properties: %w", u.Name, err)
		}
		d.ExecPaths = execPaths(props["ExecStart"])
		if pid, ok := props["MainPID"].(uint32); ok {
			d.MainPID = int(pid)
		}
	case "timer":
		p, err := b.conn.GetUnitTypePropertyContext(ctx, u.Name, "Timer", "Unit")
		if err != nil {
			return d, fmt.Errorf("%s Timer.Unit: %w", u.Name, err)
		}
		d.Triggers, _ = p.Value.Value().(string)
	}
	return d, nil
}

// execPaths extracts element 0 (the executable path) of each ExecStart
// entry, signature a(sasbttttuii). godbus decodes structs inside arrays as
// []interface{}; reflection keeps this tolerant of the exact Go type.
// Arguments (element 1) are deliberately never read.
func execPaths(v any) []string {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice {
		return nil
	}
	var out []string
	for i := range rv.Len() {
		e := rv.Index(i)
		for e.Kind() == reflect.Interface {
			e = e.Elem()
		}
		if e.Kind() != reflect.Slice || e.Len() == 0 {
			continue
		}
		first := e.Index(0)
		for first.Kind() == reflect.Interface {
			first = first.Elem()
		}
		if first.Kind() == reflect.String && first.String() != "" {
			out = append(out, first.String())
		}
	}
	return out
}
