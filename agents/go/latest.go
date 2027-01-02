package main

// What a job is allowed to do (Home 3.4.1). The server says which of three things the user has approved:
//
//	latest  the named packages, which are installed already, to the newest version that this host allows when the
//	        job starts. The host finds that version itself, checks that it comes from the approved source, and then
//	        installs exactly it, or nothing.
//	exact   the named packages in the versions and from the sources of the job, or nothing.
//	all     whatever this host offers.
//
// None of them can turn into another one: a job whose fields do not fit its intent is refused as a whole, so a
// missing field never means "everything". A server before 3.4.1 names no intent. Its jobs work as they did.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type change struct {
	ID string `json:"id"`
	To string `json:"to"`
}

// changeList is what a job really changed: the installed packages before and after it. An empty "to" is a removal.
// Complete is false when there was too much to list; the server then relies on nothing of it.
type changeList struct {
	Complete bool     `json:"complete"`
	Rows     []change `json:"rows"`
}

// outcome is what became of one named package: "updated", "current" (proven, nothing to do), "unchanged", "other"
// (another version than intended), and for a job that started nothing "offered", "missing", "held", "source" or "unknown".
type outcome struct {
	ID    string `json:"id"`
	State string `json:"state"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
}

// The report has a limit of 64 KiB with everything else in it.
const maxChanges, maxChangeBytes = 500, 28000

func validIntent(o job) bool {
	all := func(m map[string]string) bool {
		if len(m) != len(o.Packages) {
			return false
		}
		for _, n := range o.Packages {
			if _, ok := m[n]; !ok {
				return false
			}
		}
		return true
	}
	for _, s := range o.Sources {
		if len(s) > 4000 {
			return false
		}
	}
	switch o.Intent {
	case "":
		return len(o.Sources) == 0
	case "latest":
		return o.Action == "linux" && len(o.Packages) > 0 && len(o.Versions) == 0 && all(o.Sources)
	case "exact":
		return o.Action == "linux" && len(o.Packages) > 0 && all(o.Versions) && all(o.Sources)
	case "all":
		return o.Action == "linux" && len(o.Packages) == 0 && len(o.Versions) == 0 && len(o.Sources) == 0
	}
	return false
}

func names(u update, n string) bool { return u.ID == n || u.ID == "" && u.Name == n }

// sourceLines says where the offers of one package come from: a line for each architecture with its name, the
// repository as the package manager names it, and the fingerprint of its address. The server writes the same text.
func sourceLines(offers []update, name string) []string {
	lines := []string{}
	for _, u := range offers {
		if line := u.Name + "\t" + u.Source + "\t" + u.Origin; names(u, name) && !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	sort.Strings(lines)
	return lines
}

// sameSources: for a job of exact versions, every offer comes from where the user saw it.
func sameSources(offers []update, sources map[string]string) bool {
	for name, approved := range sources {
		if strings.Join(sourceLines(offers, name), "\n") != approved {
			return false
		}
	}
	return true
}

func words(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// approvedSource: the newest version may be another one than the user saw, but it is the same package, for an
// architecture that was approved, from an approved repository. A repository is its address. Its name alone counts
// only when neither side knows an address. APT and APK join the same file of several repositories to one version, so
// one approved repository among them is enough. The others install from any that has the version: then all have to be.
func approvedSource(manager string, approved string, now []string) bool {
	known := map[string][2][]string{}
	for _, line := range strings.Split(approved, "\n") {
		if f := strings.Split(line, "\t"); len(f) == 3 && f[1] != "" {
			k := known[f[0]]
			known[f[0]] = [2][]string{append(k[0], words(f[1])...), append(k[1], words(f[2])...)}
		}
	}
	for _, line := range now {
		f := strings.Split(line, "\t")
		k, ok := known[f[0]]
		if !ok || len(f) != 3 || f[1] == "" {
			return false
		}
		have, want := words(f[1]), k[0]
		if f[2] != "" || len(k[1]) > 0 {
			have, want = words(f[2]), k[1]
		}
		inside := 0
		for _, s := range have {
			if slices.Contains(want, s) {
				inside++
			}
		}
		if inside == 0 || manager != "apt-get" && manager != "apk" && inside != len(have) {
			return false
		}
	}
	return len(now) > 0
}

// chooseLatest looks at every named package before anything starts. It returns the versions to install, by name, and
// what is known about each package. One that cannot be decided stops the whole job: a part of an order is no order.
// No offer is no proof of anything. Only a package manager that says so itself makes a package "current".
func chooseLatest(manager string, snap inventory, o job) (map[string]string, []outcome, *result) {
	var rows []installedPackage
	if raw, err := json.Marshal(snap.InstalledPackages["rows"]); err == nil {
		_ = json.Unmarshal(raw, &rows)
	}
	versions, outcomes, code := map[string]string{}, []outcome{}, ""
	stop := func(state, why string) string {
		if code == "" {
			code = why
		}
		return state
	}
	for _, n := range o.Packages {
		var mine []installedPackage
		for _, r := range rows {
			if r.Name == n {
				mine = []installedPackage{r}
				break
			}
			if packageBase(manager, r.Name) == n {
				mine = append(mine, r)
			}
		}
		out := outcome{ID: n}
		held, current := false, len(mine) > 0
		for i, r := range mine {
			held, current = held || r.Held, current && r.Current
			if i == 0 || r.Installed == out.From {
				out.From = r.Installed
			} else {
				out.From = "several versions"
			}
		}
		for _, u := range snap.Updates {
			if names(u, n) {
				if out.To != "" && out.To != u.Candidate {
					out.State = stop("unknown", "CANDIDATE_UNCLEAR")
				}
				out.To = u.Candidate
			}
		}
		switch {
		case out.State != "":
		case slices.Contains(o.Excluded, n):
			out.State = stop("held", "PACKAGE_HELD")
		case len(mine) == 0:
			out.State = stop("missing", "PACKAGE_NOT_INSTALLED")
		case held:
			out.State = stop("held", "PACKAGE_HELD")
		case out.To != "" && !approvedSource(manager, o.Sources[n], sourceLines(snap.Updates, n)):
			out.State = stop("source", "SOURCE_CHANGED")
		case out.To != "":
			out.State, versions[n] = "offered", out.To
		case current:
			out.State, out.To = "current", out.From
		default:
			out.State = stop("unknown", "PACKAGE_STATUS_UNKNOWN")
		}
		outcomes = append(outcomes, out)
	}
	if code != "" {
		return nil, outcomes, &result{State: "action", Code: code, Message: "Not every selected package can be updated as approved. Nothing was started.", Outcomes: outcomes}
	}
	if len(versions) == 0 {
		return nil, outcomes, &result{State: "noop", Message: "The package manager confirms that every selected package is current. Nothing was started.", Changes: listChanges(nil, nil), Outcomes: outcomes}
	}
	return versions, outcomes, nil
}

// --- The plan of APK ----------------------------------------------------------------------------------------
//
// APK takes no version, and "--ignore" does not keep it from updating a package along with another one. So it is
// asked first what the very same command would do, and the answer has to fit the job. "apk upgrade" with names
// updates only them and what they need, never writes the host's own list of wanted packages, and leaves a name out
// without an error when that package only came along with another one (checked with apk-tools 2.14 and 3.0).

var askAPK = runCommand // replaced in tests

var (
	apkStep       = regexp.MustCompile(`^\(\s*([0-9]+)/([0-9]+)\) ([A-Z][a-z]+)(?: pinned)? (\S+)(?: \((\S+?)(?: -> (\S+?))?\))?$`)
	apkUnreliable = regexp.MustCompile(`(?i)simulation .*reliab|upgrad\w+ critical|new apk-tools`)
)

type planStep struct{ action, name, from, to string }

// readPlan returns the steps of a simulation. It returns false for an answer that is not whole or that nobody can
// rely on: a line that is not known, a missing step, no end, or a warning of APK about its own answer.
func readPlan(out string) ([]planStep, bool) {
	steps, total, ended := []planStep{}, "", false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		m := apkStep.FindStringSubmatch(line)
		switch {
		case line == "":
		case apkUnreliable.MatchString(line):
			return nil, false
		case m != nil:
			steps = append(steps, planStep{m[3], m[4], m[5], m[6]})
			if ended || m[1] != strconv.Itoa(len(steps)) || total != "" && m[2] != total {
				return nil, false
			}
			total = m[2]
		case strings.HasPrefix(line, "OK: "):
			ended = true
		case strings.HasPrefix(line, "WARNING: ") || strings.HasPrefix(line, "NOTE: ") || strings.HasPrefix(line, "fetch "):
		default:
			return nil, false
		}
	}
	return steps, ended && (total == "" || total == strconv.Itoa(len(steps)))
}

// apkPlan is nil when the command does what the job allows. "args" is the command itself. In a job of named
// packages only they and what they need may change. In a job for everything only the exceptions may not.
func apkPlan(o job, args []string, versions, installed map[string]string, outcomes []outcome) *result {
	world := worldFile()
	out, err := askAPK(slices.Insert(slices.Clone(args), 2, "--simulate"), 90*time.Second)
	refuse := func(code, message string) *result {
		return &result{State: "action", Code: code, Message: message + " Nothing was started.", PackageOutput: packageLog(out), Outcomes: outcomes}
	}
	steps, whole := readPlan(out)
	if err != nil || !whole {
		return busyOr(o, refuse("PLAN_NOT_USABLE", "APK gives no complete and reliable plan for this job."))
	}
	to := map[string]string{}
	for _, s := range steps {
		name, _, _ := strings.Cut(s.name, "@")
		update := s.action == "Upgrading" && installed[name] != "" && installed[name] == s.from && s.to != ""
		added := s.action == "Installing" && installed[name] == "" && s.from != "" && s.to == ""
		if slices.Contains(o.Excluded, name) || len(o.Packages) > 0 && (!update && !added || to[name] != "") {
			return refuse("PLAN_NOT_ALLOWED", "APK would do something that this job does not allow: "+strings.ToLower(s.action)+" "+name+".")
		}
		to[name] = s.to
	}
	refused := (*result)(nil)
	for i, u := range outcomes {
		if u.State != "offered" || to[u.ID] == versions[u.ID] {
			continue
		}
		// Left out proves nothing about the package: neither that it is locked nor that it is current. Only the rule
		// in the host's own list that names another version does.
		switch outcomes[i].State = "unknown"; {
		case to[u.ID] != "":
			refused = refuse("CANDIDATE_CHANGED", "APK plans another version than the one that this host has just found.")
		case pinned(world, u.ID, versions[u.ID]):
			outcomes[i].State = "held"
			refused = refuse("PACKAGE_HELD", "/etc/apk/world keeps "+u.ID+" at another version.")
		default:
			return refuse("PLAN_NOT_USABLE", "An update is offered for "+u.ID+", but APK leaves it out of its plan. A rule in /etc/apk/world may keep it, or it belongs to another package: then order both.")
		}
	}
	return refused
}

// pinned: an entry "name=version" for another version than the offered one.
func pinned(world, name, version string) bool {
	for _, entry := range strings.Fields(world) {
		if kept, ok := strings.CutPrefix(entry, name+"="); ok && kept != version {
			return true
		}
	}
	return false
}

// apkInputs is what APK decides from: its settings, its index, and what is installed. Each file by name, size, time and
// inode, so a look costs next to nothing. The folders are those of apk-tools 2.14 and 3.0.
func apkInputs() string {
	patterns := []string{worldPath, apkRoot + "/etc/apk/repositories", apkRoot + "/etc/apk/repositories.d/*", apkRoot + "/etc/apk/arch", apkRoot + "/etc/apk/keys/*",
		apkRoot + "/etc/apk/cache/*", apkRoot + "/var/cache/apk/*", apkRoot + "/lib/apk/db/installed", apkRoot + "/usr/lib/apk/db/installed"}
	// A repository in a folder of this host has its index there, and APK reads it directly.
	files, _ := filepath.Glob(apkRoot + "/etc/apk/repositories.d/*")
	for _, file := range append(files, apkRoot+"/etc/apk/repositories") {
		raw, _ := os.ReadFile(file)
		for _, word := range strings.Fields(string(raw)) {
			if strings.HasPrefix(word, "/") {
				patterns = append(patterns, word, word+"/*/*.tar.gz", word+"/*/*.adb")
			}
		}
	}
	found := []string{}
	for _, pattern := range patterns {
		files, _ := filepath.Glob(pattern)
		for _, file := range files {
			line := file + " ?"
			if info, err := os.Stat(file); err == nil && !info.IsDir() {
				inode := uint64(0)
				if s, ok := info.Sys().(*syscall.Stat_t); ok {
					inode = s.Ino
				}
				line = fmt.Sprintf("%s %d %d %d", file, info.Size(), info.ModTime().UnixNano(), inode)
			}
			found = append(found, line)
		}
	}
	return strings.Join(found, "\n")
}

var apkRoot = "" // another folder in tests

// worldPath is the host's own list of wanted packages. Patchplan only reads it.
var worldPath = "/etc/apk/world"

const unreadableWorld = "unreadable"

// worldFile returns the entries in order, each as it is written. APK writes the file again in an order of its own
// when it has changed a package (checked with apk-tools 2.14 and 3.0), and neither that nor a repeated entry means
// anything. Everything else counts: a version, a tag, a "!" and entries that contradict each other.
func worldFile() string {
	b, err := os.ReadFile(worldPath)
	if err != nil {
		return unreadableWorld
	}
	entries := strings.Fields(string(b))
	sort.Strings(entries)
	return "world\n" + strings.Join(slices.Compact(entries), "\n")
}

func changedNames(before, after map[string]string) []string {
	names := []string{}
	for name, version := range after {
		if before[name] != version {
			names = append(names, name)
		}
	}
	for name := range before {
		if _, ok := after[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func listChanges(before, after map[string]string) *changeList {
	list := &changeList{Complete: true, Rows: []change{}}
	for _, name := range changedNames(before, after) {
		list.Rows = append(list.Rows, change{name, after[name]})
	}
	if raw, err := json.Marshal(list.Rows); err != nil || len(list.Rows) > maxChanges || len(raw) > maxChangeBytes {
		return &changeList{Rows: []change{}}
	}
	return list
}

// afterwards says for every package what is installed now. "all": each has the version that it should have. "some":
// at least one of them was really updated to it.
func afterwards(manager string, before, after, versions map[string]string, outcomes []outcome) ([]outcome, bool, bool) {
	result, all, some := []outcome{}, true, false
	for _, u := range outcomes {
		if u.State == "current" {
			result = append(result, u)
		}
	}
	find := func(installed map[string]string, name string) string {
		if v := installed[name]; v != "" {
			return v
		}
		found := map[string]bool{}
		for n, v := range installed {
			if packageBase(manager, n) == name {
				found[v] = true
			}
		}
		if len(found) != 1 {
			return ""
		}
		for v := range found {
			return v
		}
		return ""
	}
	for _, name := range sortedKeys(versions) {
		out := outcome{ID: name, From: find(before, name), To: versions[name]}
		switch now := find(after, name); {
		case hasVersions(manager, after, map[string]string{name: versions[name]}):
			out.State = "updated"
			some = some || !sameVersions(before, after)
		case now == out.From:
			out.State, out.To, all = "unchanged", now, false
		default:
			out.State, out.To, all = "other", now, false
		}
		result = append(result, out)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, all, some
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

const fromRepoFormat = "%{name}.%{arch}\t%{from_repo}\n"

// fromSources asks DNF afterwards which repository it has taken each package from. DNF reads the repositories again
// for a transaction and has no way to name one for a package. APT and Zypper need no such question: APT installs from
// the index that was just compared, and the arguments of Zypper name the repository.
func fromSources(manager string, offers []update, o job, versions map[string]string) bool {
	if manager != "dnf" && manager != "dnf5" || len(o.Sources) == 0 {
		return true
	}
	want := map[string][]string{}
	for name := range versions {
		for _, u := range offers {
			if names(u, name) {
				want[u.Name] = words(u.Source)
			}
		}
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out, err := runCommand(append([]string{manager, "-q", "repoquery", "--installed", "--queryformat", fromRepoFormat}, keys...), 45*time.Second)
	if err != nil {
		return false
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Split(strings.TrimSpace(line), "\t"); len(f) == 2 && slices.Contains(want[f[0]], f[1]) {
			seen[f[0]] = true
		}
	}
	return len(seen) == len(want)
}

// --- Where an offer comes from ------------------------------------------------------------------------------

// fingerprint of the address of a repository, without a user name and password in it. What follows a "?" counts: the
// repositories of Fedora differ in nothing else.
func fingerprint(address string) string {
	address = strings.Join(strings.Fields(address), " ")
	if address == "" {
		return ""
	}
	head, rest, _ := strings.Cut(address, " ")
	if u, err := url.Parse(head); err == nil {
		u.User, u.Fragment = nil, ""
		head = strings.TrimRight(u.String(), "/")
	}
	sum := sha256.Sum256([]byte(head + " " + rest))
	return hex.EncodeToString(sum[:16])
}

// originOf joins the fingerprints of the named repositories. One that is not known leaves all of it empty.
func originOf(repositories []string, addresses map[string][]string) string {
	found := []string{}
	for _, name := range repositories {
		if len(addresses[name]) == 0 {
			return ""
		}
		for _, address := range addresses[name] {
			f := fingerprint(address)
			if f == "" {
				return ""
			}
			if !slices.Contains(found, f) {
				found = append(found, f)
			}
		}
	}
	sort.Strings(found)
	if len(found) > 16 {
		return ""
	}
	return strings.Join(found, ",")
}

// --- What "apt-cache policy" says ---

// aptPackage is one package of its answer. APT lists the versions from the newest to the oldest.
type aptPackage struct {
	installed, candidate string
	order                []string
	versions             map[string][]aptSource
}

// aptSource is one line below a version: the address, and the suite with the component and the architecture.
type aptSource struct {
	address, index string
	barred         bool // a negative priority: APT never takes a version from there
}

var aptSourceRE = regexp.MustCompile(`^\s*(-?)\d+\s+([a-z][a-z0-9+.-]*:\S+)\s+(.+?)\s+Packages\s*$`)

func aptRepository(line string) (aptSource, bool) {
	m := aptSourceRE.FindStringSubmatch(line)
	if m == nil {
		return aptSource{}, false
	}
	return aptSource{m[2], m[3], m[1] != ""}, true
}

func (s aptSource) suite() string { suite, _, _ := strings.Cut(s.index, " "); return suite }
func (s aptSource) web() bool {
	return !s.barred && (strings.HasPrefix(s.address, "http://") || strings.HasPrefix(s.address, "https://")) && len(strings.Fields(s.index)) == 2
}

// latest is the newest version that a repository on the network has.
func (p aptPackage) latest() (string, string) {
	for _, version := range p.order {
		for _, s := range p.versions[version] {
			if s.web() {
				return version, httpOrigin(s.address) + " · " + s.suite()
			}
		}
	}
	return "", ""
}

// origin is the fingerprint of every repository that has the version.
func (p aptPackage) origin(version string) string {
	found := []string{}
	for _, s := range p.versions[version] {
		if f := fingerprint(s.address + " " + s.index); !slices.Contains(found, f) && len(found) < 16 {
			found = append(found, f)
		}
	}
	sort.Strings(found)
	return strings.Join(found, ",")
}

func readAptPolicy(output string, rows map[string]aptPackage) {
	name, version := "", ""
	for _, line := range strings.Split(output, "\n") {
		row, trimmed := rows[name], strings.TrimSpace(line)
		if m := aptPolicyPackageRE.FindStringSubmatch(line); m != nil {
			if name, version = m[1], ""; name == "" {
				name = m[2]
			}
			row = aptPackage{versions: map[string][]aptSource{}}
		} else if name == "" {
			continue
		} else if value, ok := strings.CutPrefix(trimmed, "Installed: "); ok {
			row.installed = strings.TrimPrefix(value, "(none)")
		} else if value, ok := strings.CutPrefix(trimmed, "Candidate: "); ok {
			row.candidate = strings.TrimPrefix(value, "(none)")
		} else if m := aptPolicyVersionRE.FindStringSubmatch(line); m != nil {
			version, row.order = m[1], append(row.order, m[1])
		} else if s, ok := aptRepository(line); ok && version != "" {
			row.versions[version] = append(row.versions[version], s)
		}
		rows[name] = row
	}
}

var dnfRepositoryFolders = []string{"/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d"}

// dnfAddresses reads where each repository of DNF gets its packages from, as it is configured. A mirror that DNF
// picks for one download is not in it.
func dnfAddresses(folders []string) map[string][]string {
	addresses := map[string][]string{}
	for _, folder := range folders {
		files, _ := filepath.Glob(filepath.Join(folder, "*.repo"))
		for _, file := range files {
			raw, err := os.ReadFile(file)
			if err != nil {
				continue
			}
			section, key := "", ""
			for _, line := range strings.Split(string(raw), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
					continue
				}
				if trimmed[0] == '[' && strings.HasSuffix(trimmed, "]") {
					section, key = trimmed[1:len(trimmed)-1], ""
					continue
				}
				value := trimmed
				if line[0] != ' ' && line[0] != '\t' {
					var ok bool
					if key, value, ok = strings.Cut(trimmed, "="); !ok {
						key = ""
					}
					key = strings.TrimSpace(key)
				}
				if section != "" && (key == "baseurl" || key == "mirrorlist" || key == "metalink") {
					for _, address := range words(value) {
						addresses[section] = append(addresses[section], key+":"+address)
					}
				}
			}
		}
	}
	return addresses
}

// apkPolicy reads "apk policy": which repository has which version. A tagged repository ("@edge ...") is only for
// packages that the administrator has tagged.
func apkPolicy(installed map[string]string, updates map[string]update, current map[string]bool) {
	keys := sortedKeys(installed)
	for start := 0; start < len(keys); start += 200 {
		out, err := runCommand(append([]string{"apk", "--no-network", "policy"}, keys[start:min(start+200, len(keys))]...), 45*time.Second)
		if err == nil {
			readPolicy(out, installed, updates, current)
		}
	}
}

func readPolicy(out string, installed map[string]string, updates map[string]update, current map[string]bool) {
	name, version := "", ""
	from := map[string]map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		switch text := strings.TrimSpace(line); {
		case strings.HasSuffix(line, " policy:"):
			name, version = strings.TrimSuffix(line, " policy:"), ""
			from[name] = map[string][]string{}
		case strings.HasPrefix(line, "    ") && name != "" && version != "":
			if text != "lib/apk/db/installed" && text != "usr/lib/apk/db/installed" {
				from[name][version] = append(from[name][version], text)
			}
		case strings.HasPrefix(line, "  ") && strings.HasSuffix(text, ":"):
			version = strings.TrimSuffix(text, ":")
		}
	}
	for name, versions := range from {
		if u, ok := updates[name]; ok {
			sources, origins := []string{}, []string{}
			for _, repository := range versions[u.Candidate] {
				if !strings.HasPrefix(repository, "@") {
					sources, origins = append(sources, apkName(repository)), append(origins, fingerprint(repository))
				}
			}
			sort.Strings(sources)
			sort.Strings(origins)
			u.Source, u.Origin = strings.Join(slices.Compact(sources), ", "), strings.Join(slices.Compact(origins), ",")
			updates[name] = u
		} else if len(versions[installed[name]]) > 0 {
			current[name] = true
		}
	}
}

// apkName is what a page can show of a repository: the last two parts of its address ("v3.23/main").
func apkName(address string) string {
	parts := strings.FieldsFunc(address, func(r rune) bool { return r == '/' })
	return strings.Map(func(r rune) rune {
		if r == ',' || r == ' ' || r == '@' || r == ':' {
			return '_'
		}
		return r
	}, strings.Join(parts[max(0, len(parts)-2):], "/"))
}

// zypperCurrent: a package is current when a repository has its installed version and Zypper lists no update. A lock
// also hides updates, so a locked package is held and not current.
func zypperCurrent(installed map[string]string, updates map[string]update, current map[string]bool, details map[string]installedPackage) {
	out, err := runCommand([]string{"zypper", "--non-interactive", "--no-refresh", "--xmlout", "locks"}, 45*time.Second)
	var locks struct {
		Rows []struct {
			Names []string `xml:"name"`
		} `xml:"locks>lock"`
	}
	if err != nil || xml.Unmarshal([]byte(out), &locks) != nil {
		return // nothing is known about locks, so nothing is proven
	}
	for name, p := range details {
		for _, lock := range locks.Rows {
			for _, pattern := range lock.Names {
				if ok, bad := path.Match(pattern, packageBase("zypper", name)); ok || bad != nil {
					p.Held = true
					details[name] = p
				}
			}
		}
	}
	out, err = runCommand([]string{"zypper", "--non-interactive", "--no-refresh", "--xmlout", "search", "--installed-only", "--details", "--type", "package"}, 90*time.Second)
	var found struct {
		Rows []struct {
			Name       string `xml:"name,attr"`
			Arch       string `xml:"arch,attr"`
			Edition    string `xml:"edition,attr"`
			Repository string `xml:"repository,attr"`
			Status     string `xml:"status,attr"`
		} `xml:"search-result>solvable-list>solvable"`
	}
	if err != nil || xml.Unmarshal([]byte(out), &found) != nil {
		return
	}
	for _, r := range found.Rows {
		id := r.Name + "." + r.Arch
		if _, offered := updates[id]; !offered && r.Status == "installed" && r.Repository != "" && !strings.HasPrefix(r.Repository, "(") && r.Edition == installed[id] && !details[id].Held {
			current[id] = true
		}
	}
}
