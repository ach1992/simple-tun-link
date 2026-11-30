package systemdunit

import "strings"

// MatchesExecStart verifies the complete systemctl show command observation,
// not a substring of argv. Callers own their path/argument admission and any
// required live process checks; this alone is not service ownership proof.
func MatchesExecStart(value, binary string, args []string, extended bool) bool {
	if binary == "" || len(args) == 0 {
		return false
	}
	argv := strings.Join(append([]string{binary}, args...), " ")
	// Reject ambiguous delimiters in the manager's textual projection.
	if strings.ContainsAny(argv, "{}\x00\r\n") || strings.Contains(argv, " ; ") {
		return false
	}
	flags := "ignore_errors=no"
	if extended {
		flags = "flags="
	}
	prefix := "{ path=" + binary + " ; argv[]=" + argv + " ; " + flags + " ; "
	if !strings.HasPrefix(value, prefix) || !strings.HasSuffix(value, " }") ||
		strings.Count(value, "{") != 1 || strings.Count(value, "}") != 1 || strings.Count(value, "argv[]=") != 1 {
		return false
	}
	fields := strings.Split(strings.TrimSuffix(strings.TrimPrefix(value, prefix), " }"), " ; ")
	if len(fields) != 5 {
		return false
	}
	for i, key := range []string{"start_time=", "stop_time=", "pid=", "code=", "status="} {
		if !strings.HasPrefix(fields[i], key) {
			return false
		}
	}
	return true
}
