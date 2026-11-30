package systemdunit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	managerName                 = "org.freedesktop.systemd1"
	managerIF                   = managerName + ".Manager"
	unitIF                      = managerName + ".Unit"
	managerPath dbus.ObjectPath = "/org/freedesktop/systemd1"
)

var ErrUnitExists = errors.New("systemd transient unit already exists")

func busFailure(message string, err error) error {
	var remote dbus.Error
	if errors.As(err, &remote) {
		if remote.Name == managerName+".UnitExists" {
			return errors.Join(errors.New(message), ErrUnitExists)
		}
		return fmt.Errorf("%s (%s)", message, remote.Name)
	}
	return fmt.Errorf("%s: %w", message, err)
}

// UnitLease owns a reference on a systemd unit, not a process invocation.
// RefUnit prevents ordinary garbage collection/recreation of the loaded
// unit. AddRef does the same atomically with StartTransientUnit. Automatic
// service restart within that definition is not another unit owner.
// Use a dedicated authenticated system bus connection, never a shared one
// or a fresh connection for the mutation. No retry across disconnect.
type UnitLease struct {
	conn       *dbus.Conn
	owner      string
	name       string
	manager    dbus.BusObject
	unit       dbus.BusObject
	signals    chan *dbus.Signal
	referenced bool
	invalid    bool
}

const systemBusSocket = "/run/dbus/system_bus_socket"

// SystemBusAvailable is an early runtime capability check before the
// Engine reserves effects. OpenUnitLease subsequently authenticates PID1
// and obtains the reference; a socket alone does not prove manager access.
func SystemBusAvailable() error {
	info, err := os.Stat(systemBusSocket)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return errors.New("systemd system bus unavailable; restore the host's standard D-Bus system service before managing MASQUE")
	}
	return nil
}

func OpenUnitLease(ctx context.Context, name string) (*UnitLease, error) {
	if ctx == nil || ctx.Err() != nil || name == "" {
		return nil, errors.New("systemd unit lease identity unavailable")
	}
	// Fixed local system bus, not an environment-selected bus.
	conn, err := dbus.Connect("unix:path="+systemBusSocket, dbus.WithContext(ctx), dbus.WithSignalHandler(dbus.NewSequentialSignalHandler()))
	if err != nil {
		return nil, errors.New("systemd system bus unavailable for unit ownership reference")
	}
	l := &UnitLease{conn: conn, name: name, signals: make(chan *dbus.Signal, 32)}
	ok := false
	defer func() {
		if !ok {
			l.Close()
		}
	}()
	// Address the actual PID1 unique bus owner. A new bus owner must
	// not receive a replay of a mutation from this lease.
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, managerName).Store(&l.owner); err != nil || !strings.HasPrefix(l.owner, ":") {
		return nil, errors.New("systemd manager unique bus identity unavailable")
	}
	var pid, uid uint32
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixProcessID", 0, l.owner).Store(&pid); err != nil || pid != 1 {
		return nil, errors.New("systemd system bus owner is not PID1")
	}
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixUser", 0, l.owner).Store(&uid); err != nil || uid != 0 {
		return nil, errors.New("systemd system bus owner is not root")
	}
	l.manager = conn.Object(l.owner, managerPath)
	conn.Signal(l.signals)
	for _, rule := range []struct {
		member string
		arg    int
	}{
		{"JobRemoved", 2}, {"UnitRemoved", 0}, {"Reloading", -1},
	} {
		opts := []dbus.MatchOption{dbus.WithMatchSender(l.owner), dbus.WithMatchInterface(managerIF), dbus.WithMatchObjectPath(managerPath), dbus.WithMatchMember(rule.member)}
		if rule.arg >= 0 {
			opts = append(opts, dbus.WithMatchArg(rule.arg, name))
		}
		if err := conn.AddMatchSignalContext(ctx, opts...); err != nil {
			return nil, errors.New("systemd job subscription unavailable")
		}
	}
	if err := l.manager.CallWithContext(ctx, managerIF+".Subscribe", 0).Err; err != nil {
		return nil, errors.New("systemd manager job subscription failed")
	}
	ok = true
	return l, nil
}

func (l *UnitLease) Close() {
	if l != nil && l.conn != nil {
		_ = l.conn.Close()
	}
}

// RefExisting must precede the caller's final complete ownership readback.
func (l *UnitLease) RefExisting(ctx context.Context) error {
	if l.referenced {
		return errors.New("systemd unit already referenced")
	}
	if err := l.manager.CallWithContext(ctx, managerIF+".RefUnit", 0, l.name).Err; err != nil {
		return busFailure("systemd existing unit reference unavailable", err)
	}
	l.referenced = true
	return l.bind(ctx)
}

func (l *UnitLease) bind(ctx context.Context) error {
	var p dbus.ObjectPath
	if err := l.manager.CallWithContext(ctx, managerIF+".GetUnit", 0, l.name).Store(&p); err != nil || !p.IsValid() || p == "/" {
		return errors.New("systemd referenced unit object unavailable")
	}
	l.unit = l.conn.Object(l.owner, p)
	return l.Check(ctx)
}

// TransientService is the exact immutable execution definition submitted
// by the selected host adapter, using the manager's native property types.
type TransientService struct {
	Description  string
	Executable   string
	Args         []string
	RestartDelay time.Duration
}
type property struct {
	Name  string
	Value dbus.Variant
}
type execStart struct {
	Path          string
	Args          []string
	IgnoreFailure bool
}
type auxiliary struct {
	Name       string
	Properties []property
}

func prop(name string, value any) property { return property{name, dbus.MakeVariant(value)} }

func (l *UnitLease) Create(ctx context.Context, s TransientService) error {
	if l.referenced || s.Description == "" || s.Executable == "" || len(s.Args) == 0 {
		return errors.New("invalid transient service request")
	}
	if err := l.checkEvents(); err != nil {
		return err
	}
	props := []property{
		prop("Description", s.Description),
		prop("Type", "exec"),
		prop("Restart", "on-failure"),
		prop("RestartUSec", uint64(s.RestartDelay/time.Microsecond)),
		prop("CollectMode", "inactive-or-failed"),
		prop("KillMode", "control-group"),
		prop("UMask", uint32(0077)),
		prop("NoNewPrivileges", true),
		prop("AddRef", true),
		prop("ExecStart", []execStart{{s.Executable, append([]string{s.Executable}, s.Args...), false}}),
	}
	var job dbus.ObjectPath
	// StartTransientUnit refuses an existing loaded unit. AddRef pins
	// the newly created definition before any async start job executes.
	if err := l.manager.CallWithContext(ctx, managerIF+".StartTransientUnit", 0, l.name, "fail", props, []auxiliary{}).Store(&job); err != nil {
		return busFailure("systemd transient create/job acknowledgement unavailable", err)
	}
	l.referenced = true
	if err := l.waitJob(ctx, job); err != nil {
		return err
	}
	return l.bind(ctx)
}

// Job uses the referenced Unit object and fail mode, never replaces an
// already queued conflicting job. This is a unit-scoped operation, not
// an InvocationID-conditional API.
func (l *UnitLease) Job(ctx context.Context, operation string) error {
	if operation != "Start" && operation != "Stop" {
		return errors.New("unsupported systemd scoped job")
	}
	if err := l.Check(ctx); err != nil {
		return err
	}
	var job dbus.ObjectPath
	if err := l.unit.CallWithContext(ctx, unitIF+"."+operation, 0, "fail").Store(&job); err != nil {
		return busFailure("systemd referenced "+operation+" job acknowledgement unavailable", err)
	}
	return l.waitJob(ctx, job)
}

func (l *UnitLease) event(s *dbus.Signal) error {
	if s == nil || s.Sender != l.owner || s.Path != managerPath {
		return nil
	}
	switch s.Name {
	case managerIF + ".Reloading":
		l.invalid = true
	case managerIF + ".UnitRemoved":
		if l.unit != nil && len(s.Body) == 2 && s.Body[0] == l.name {
			l.invalid = true
		}
	}
	if l.invalid {
		return errors.New("systemd manager or referenced unit changed during operation")
	}
	return nil
}

func (l *UnitLease) checkEvents() error {
	if l.invalid || !l.conn.Connected() {
		return errors.New("systemd unit lease lost")
	}
	for {
		select {
		case s, ok := <-l.signals:
			if !ok {
				return errors.New("systemd unit lease disconnected")
			}
			if err := l.event(s); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

func (l *UnitLease) waitJob(ctx context.Context, job dbus.ObjectPath) error {
	if !job.IsValid() || !strings.HasPrefix(string(job), "/org/freedesktop/systemd1/job/") {
		return errors.New("systemd job identity unavailable")
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-l.conn.Context().Done():
			return errors.New("systemd job connection lost")
		case s, ok := <-l.signals:
			if !ok {
				return errors.New("systemd job subscription lost")
			}
			if err := l.event(s); err != nil {
				return err
			}
			if s == nil || s.Sender != l.owner || s.Path != managerPath || s.Name != managerIF+".JobRemoved" || len(s.Body) != 4 || s.Body[1] != job {
				continue
			}
			if s.Body[2] != l.name || s.Body[3] != "done" {
				return errors.New("systemd exact job did not complete successfully")
			}
			return l.checkEvents()
		}
	}
}

func (l *UnitLease) Check(ctx context.Context) error {
	if !l.referenced || l.unit == nil {
		return errors.New("systemd unit reference missing")
	}
	if err := l.checkEvents(); err != nil {
		return err
	}
	var p dbus.ObjectPath
	if err := l.manager.CallWithContext(ctx, managerIF+".GetUnit", 0, l.name).Store(&p); err != nil || p != l.unit.Path() {
		return errors.New("systemd referenced unit object changed")
	}
	return l.checkEvents()
}

// Release confirms our reference still exists before allowing collection.
// Close also releases it on failures; do not issue a compensating job on
// another connection when a lease has been lost.
func (l *UnitLease) Release(ctx context.Context) error {
	if err := l.Check(ctx); err != nil {
		return err
	}
	if err := l.unit.CallWithContext(ctx, unitIF+".Unref", 0).Err; err != nil {
		return busFailure("systemd unit reference release unconfirmed", err)
	}
	l.referenced = false
	return nil
}
