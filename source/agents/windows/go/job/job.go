// Package job implements the Patchplan reservation and result protocol for the Windows agent.
// The host adapter must serialize calls to a given journal (go-job.lock).
//
// 3.3.0 semantics, shared with the Linux agent and Runner.ps1:
//   - a validation failure before any mutation reports failed or action;
//   - an outcome that cannot be determined after a possible mutation reports unknown and sets
//     a persistent local hold that only a local administrator can lift;
//   - a running execution is observed, never killed, never finalised, never replaced;
//   - a reservation interrupted before execution is abandoned locally without a new claim;
//   - a permanently rejected result is archived with its reason; credentials problems keep
//     the journal; transient errors retry with bounded backoff. Inventory is never blocked.
package job

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var idPattern = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var reservationPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

type Offer struct {
	ID          string   `json:"id"`
	Reservation string   `json:"reservation"`
	Action      string   `json:"action"`
	Packages    []string `json:"packages"`
	Excluded    []string `json:"excluded"`
	Deadline    int64    `json:"deadline"`
	// Set by a server that gives every attempt its own ID (jobAttemptsV1). Fixed for the life of the job.
	Attempt int `json:"attempt,omitempty"`
	// What this job is for, by package: a WinGet version, and source, or UpdateID and revision of the updates of a KB. Only compared
	// with the offers of this host, by the worker.
	Versions map[string]string `json:"versions,omitempty"`
	// What the user has approved ("latest", "exact", "all"), and for "latest" what may not change: the catalog source
	// of a program, or the UpdateIDs of a KB. Checked by the worker (Test-JobIntent). Empty from an older server.
	Intent  string            `json:"intent,omitempty"`
	Sources map[string]string `json:"sources,omitempty"`
}

// Change is one update that a job installed. Outcome is what became of one named package. The worker writes both.
type Change struct {
	ID       string `json:"id"`
	To       string `json:"to,omitempty"`
	Source   string `json:"source,omitempty"`
	Identity string `json:"identity,omitempty"`
}
type ChangeList struct {
	Complete bool     `json:"complete"`
	Rows     []Change `json:"rows"`
}
type Outcome struct {
	ID    string `json:"id"`
	State string `json:"state"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
}

type Result struct {
	ID            string `json:"id"`
	State         string `json:"state"`
	Message       string `json:"message"`
	Code          string `json:"code,omitempty"`
	Installed     string `json:"installed,omitempty"`
	PackageOutput string `json:"packageOutput,omitempty"`
	Reboot        bool   `json:"reboot,omitempty"`
	// Nothing was started and another installation is confirmed: the only result that the server may retry.
	RetryDisposition string      `json:"retryDisposition,omitempty"`
	Changes          *ChangeList `json:"changes,omitempty"`
	Outcomes         []Outcome   `json:"outcomes,omitempty"`
	// Only in the report, for a job with an attempt.
	Reservation     string `json:"reservation,omitempty"`
	MutationStarted *bool  `json:"mutationStarted,omitempty"`
}

// SafeBusy may be said only by code that has not yet reached an installer, never as a conclusion from an
// error, an HRESULT or a text.
const SafeBusy = "SAFE_PRE_MUTATION_BUSY"

// consistent: a result that claims that nothing was started contains nothing that was.
func (r Result) consistent() bool {
	return r.RetryDisposition == "" || r.RetryDisposition == SafeBusy && r.State == "action" && r.Code == "PACKAGE_MANAGER_BUSY" &&
		r.Installed == "" && r.PackageOutput == "" && !r.Reboot && r.Changes == nil && r.Outcomes == nil
}

// Activity is what the host says about other installations before a job starts.
type Activity int

const (
	Idle        Activity = iota
	Busy                 // another installation is confirmed
	RestartOpen          // a requested restart of the host may still happen
	Unsettled            // the other channel has an outcome that nobody has verified, or a local hold
	Unreadable           // cannot be determined: nothing is started, and nobody is told that the host is merely busy
)

type entry struct {
	Schema           int    `json:"schema,omitempty"`
	Offer            Offer  `json:"offer"`
	Phase            string `json:"phase"`
	Boot             string `json:"boot,omitempty"`
	Started          int64  `json:"started,omitempty"`
	Result           Result `json:"result"`
	MutationStarted  bool   `json:"mutationStarted,omitempty"`
	ExecutorLaunched int64  `json:"executorLaunched,omitempty"`
}

// DeliveryError carries the HTTP status of a rejected protocol request.
type DeliveryError struct{ Status int }

func (e *DeliveryError) Error() string { return "Patchplan returned HTTP " + strconv.Itoa(e.Status) }

var (
	ErrHeld         = errors.New("a local mutation hold is active; no new job is claimed")
	ErrStillActive  = errors.New("the previous job is still executing; it is observed, not replaced")
	ErrUndelivered  = errors.New("the job result remains journaled for a later delivery")
	ErrInvalidOffer = errors.New("invalid or incompatible job offer")
)

type Server interface {
	Claim(context.Context, Offer) (bool, error)
	Report(context.Context, Result) error
}

type Host interface {
	Execute(context.Context, Offer) (Result, error)
	BootID(context.Context) (string, error)
	// RequestRestart asks for one restart after the local policy and Guard admitted the job. A
	// result means that no restart was requested (denied or refused by Windows). An error means
	// that the outcome is not known.
	RequestRestart(context.Context, Offer) (*Result, error)
	// ExecutorActive reports a running execute worker or Windows Installer transaction.
	// Any doubt counts as active: this is asked to observe a job, never to start or to retry one.
	ExecutorActive() (bool, string)
	// Ready reports what stands against starting a change on this host now, in either channel.
	Ready() (Activity, string)
}

type Engine struct {
	Server  Server
	Host    Host
	Journal string
	Channel string
	Now     func() time.Time
	Backoff []time.Duration // delivery retries for transient errors; nil means the default
}

var defaultBackoff = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

func (e Engine) dir() string { return filepath.Dir(e.Journal) }

// Run finishes or resumes one journaled job before considering a new offer.
func (e Engine) Run(ctx context.Context, offer *Offer) error {
	// The restart that was given up on has happened after all: nothing is left to decide.
	if h, _ := ReadHold(e.dir()); h != nil && h.Code == HoldRestart {
		if boot, err := e.Host.BootID(ctx); err == nil && NewBootObserved(h.Boot, boot) {
			if err := os.Remove(statePath(e.dir(), "hold.json")); err != nil {
				return err
			}
		}
	}
	current, err := load(e.Journal)
	if errors.Is(err, errInvalidJournal) {
		if qerr := quarantine(e.Journal, e.Now()); qerr != nil {
			return qerr
		}
		return ErrHeld
	}
	if err != nil {
		return err
	}
	fresh := false
	if current == nil {
		if offer == nil {
			return nil
		}
		if h, _ := ReadHold(e.dir()); h != nil {
			return ErrHeld
		}
		pruneArchives(e.dir(), keepRejected, keepRejectedBytes) // evidence of holds released since then
		if !e.validOffer(*offer) {
			return ErrInvalidOffer
		}
		current, fresh = &entry{Schema: journalSchema, Offer: *offer, Phase: "claiming"}, true
	}
	if !e.validOffer(current.Offer) {
		if qerr := quarantine(e.Journal, e.Now()); qerr != nil {
			return qerr
		}
		return ErrHeld
	}
	switch current.Phase {
	case "claiming":
		if fresh {
			return e.claimAndRun(ctx, current)
		}
		// The journal proves that nothing started. Never claim again: the offer may be stale.
		return e.finish(ctx, current, Result{State: "action", Code: "CLAIM_ABANDONED",
			Message: "The claim was interrupted before execution; the job was not started."})
	case "executing":
		if active, _ := e.active(current); active {
			return ErrStillActive
		}
		if current.MutationStarted {
			return e.finish(ctx, current, Result{State: "unknown", Code: "OUTCOME_UNKNOWN",
				Message: "Installation was interrupted. Verify the host locally and request a fresh inventory."})
		}
		return e.finish(ctx, current, Result{State: "action", Code: "INTERRUPTED_BEFORE_MUTATION",
			Message: "The job was interrupted before any installation started."})
	case "reboot":
		return e.verifyRestart(ctx, current)
	case "result":
		return e.publish(ctx, current)
	}
	return errors.New("unrecognized Windows agent journal phase")
}

func (e Engine) validOffer(o Offer) bool {
	if !idPattern.MatchString(o.ID) || !reservationPattern.MatchString(o.Reservation) || o.Deadline <= 0 ||
		len(o.Packages) > 50 || len(o.Excluded) > 2500 || o.Attempt < 0 || o.Attempt > 6 {
		return false
	}
	for name, version := range o.Versions {
		if !slices.Contains(o.Packages, name) || version == "" || len(version) > 65536 {
			return false
		}
	}
	if o.Action == "reboot" {
		return e.Channel == "windows-update" && len(o.Packages) == 0 && len(o.Excluded) == 0
	}
	if o.Action != e.Channel || o.Packages == nil || (e.Channel != "windows-update" && e.Channel != "winget") {
		return false
	}
	for _, v := range append(append([]string{}, o.Packages...), o.Excluded...) {
		if !packageNameFor(e.Channel, v) {
			return false
		}
	}
	return true
}

func (e Engine) active(current *entry) (bool, string) {
	if active, why := e.Host.ExecutorActive(); active {
		return true, why
	}
	if current != nil && current.ExecutorLaunched > 0 && e.Now().Sub(time.UnixMilli(current.ExecutorLaunched)) < executorStartWait {
		return true, "execute worker starting"
	}
	return false, ""
}

func (e Engine) claimAndRun(ctx context.Context, current *entry) error {
	if err := save(e.Journal, current); err != nil {
		return err
	}
	accepted, err := e.Server.Claim(ctx, current.Offer)
	if err != nil {
		return err
	}
	if !accepted {
		return clear(e.Journal)
	}
	if e.Now().UnixMilli() >= current.Offer.Deadline {
		return e.finish(ctx, current, Result{State: "action", Code: "START_WINDOW_EXPIRED", Message: "The maintenance start window expired."})
	}
	switch activity, why := e.Host.Ready(); activity {
	case Idle:
	case Busy:
		busy := Result{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "Another installation is running (" + why + "). Nothing was started.", RetryDisposition: SafeBusy}
		return e.finish(ctx, current, busy)
	case RestartOpen:
		return e.finish(ctx, current, Result{State: "action", Code: "RESTART_PENDING", Message: "A restart of the host is open (" + why + "). Nothing was started."})
	case Unsettled:
		return e.finish(ctx, current, Result{State: "action", Code: "HOST_HELD", Message: "The other Windows channel is not settled (" + why + "). Nothing was started. Check the host and release the hold there."})
	default:
		return e.finish(ctx, current, Result{State: "action", Code: "PACKAGE_STATE_UNREADABLE",
			Message: "Could not determine whether another installation is running (" + why + "). Nothing was started."})
	}
	if current.Offer.Action == "reboot" {
		return e.restart(ctx, current)
	}
	// Persist before the worker may mutate anything.
	current.Phase, current.MutationStarted, current.ExecutorLaunched = "executing", true, e.Now().UnixMilli()
	if err := save(e.Journal, current); err != nil {
		return err
	}
	result, err := e.Host.Execute(ctx, current.Offer)
	if err != nil || !validState(result.State) || result.Message == "" || !result.consistent() {
		result = Result{State: "unknown", Code: "OUTCOME_UNKNOWN",
			Message: "The installation outcome could not be determined. Verify the host locally and request a fresh inventory."}
	}
	return e.finish(ctx, current, result)
}

func (e Engine) restart(ctx context.Context, current *entry) error {
	boot, err := e.Host.BootID(ctx)
	if err != nil || boot == "" {
		return e.finish(ctx, current, Result{State: "action", Message: "Could not read the boot identity before requesting a restart."})
	}
	current.Phase, current.Boot, current.Started, current.MutationStarted = "reboot", boot, e.Now().UnixMilli(), true
	if err := save(e.Journal, current); err != nil {
		return err
	}
	refused, err := e.Host.RequestRestart(ctx, current.Offer)
	if err != nil {
		// Windows may have accepted the request. The journal keeps the restart open: the next
		// cycle observes the boot identity and never requests a second restart.
		return nil
	}
	if refused == nil {
		return nil
	}
	if (refused.State != "action" && refused.State != "failed") || refused.Message == "" {
		refused = &Result{State: "failed", Code: "RESTART_FAILED", Message: "The restart adapter returned an invalid refusal."}
	}
	return e.finish(ctx, current, *refused)
}

func (e Engine) verifyRestart(ctx context.Context, current *entry) error {
	if current.Boot == "" || current.Started <= 0 {
		return errors.New("invalid saved Windows restart evidence")
	}
	boot, err := e.Host.BootID(ctx)
	if err == nil && NewBootObserved(current.Boot, boot) {
		return e.finish(ctx, current, Result{State: "verified", Message: "A new boot was observed."})
	}
	if e.Now().UnixMilli()-current.Started >= (10 * time.Minute).Milliseconds() {
		// Unknown for the server. The host may still go down, so it takes no new work (publish).
		return e.finish(ctx, current, Result{State: "unknown", Code: "RESTART_NOT_OBSERVED",
			Message: "A restart could not be verified within ten minutes."})
	}
	return err
}

// NewBootObserved compares boot identities of the form "bootid=<n>;tick=<ms>" (N-14). A new
// boot is observed when the Windows boot counter changed or the monotonic uptime went back.
// Wall-clock boot times are never compared; an unknown identity is never "new".
func NewBootObserved(recorded, current string) bool {
	parse := func(s string) (id string, tick uint64, ok bool) {
		var haveTick bool
		for _, part := range strings.Split(s, ";") {
			k, v, found := strings.Cut(part, "=")
			if !found {
				return "", 0, false
			}
			switch k {
			case "bootid":
				if v != "" && strings.Trim(v, "0123456789") != "" {
					return "", 0, false
				}
				id = v
			case "tick":
				n, err := strconv.ParseUint(v, 10, 64)
				if err != nil {
					return "", 0, false
				}
				tick, haveTick = n, true
			default:
				return "", 0, false
			}
		}
		return id, tick, haveTick
	}
	oldID, oldTick, ok1 := parse(recorded)
	newID, newTick, ok2 := parse(current)
	if !ok1 || !ok2 {
		return false
	}
	return oldID != "" && newID != "" && oldID != newID || newTick < oldTick
}

// retryable: another attempt could only install what the first one was for. For a named WinGet package that
// depends on the module installing exactly the version and source that were compared (-Version). Until that is
// shown on real Windows with the SYSTEM account, such a job is not tried again.
func retryable(o Offer) bool {
	return o.Action == "windows-update" || o.Action == "winget" && len(o.Packages) == 0
}

// finish ends a job in the journal. An unknown outcome closes the host first: a stop between the two
// writes leaves the earlier phase with the hold, and the next run decides again. The other order
// left a finished job on an open host. Delivery never sets a hold, so one that a local
// administrator released does not come back while the result still waits for the server.
func (e Engine) finish(ctx context.Context, current *entry, result Result) error {
	result.ID = current.Offer.ID
	if !retryable(current.Offer) {
		result.RetryDisposition = ""
	}
	if result.State == "unknown" {
		h := Hold{Schema: 1, Code: HoldOutcomeUnknown, Since: e.Now().UnixMilli(), Job: result.ID, Detail: result.Message}
		if result.Code == HoldRestart {
			h.Code, h.Boot = HoldRestart, current.Boot
		}
		if err := ensureHold(e.dir(), h); err != nil {
			return err
		}
	}
	current.Phase, current.Result = "result", result
	if err := save(e.Journal, current); err != nil {
		return err
	}
	return e.publish(ctx, current)
}

// classify maps a delivery error to delivered, rejected (archive), auth (keep) or retry.
func classify(err error) (string, int) {
	if err == nil {
		return "delivered", 0
	}
	var d *DeliveryError
	if errors.As(err, &d) {
		switch {
		case d.Status == 401 || d.Status == 403:
			return "auth", d.Status
		case d.Status == 408 || d.Status == 425 || d.Status == 429 || d.Status >= 500:
			return "retry", d.Status
		case d.Status >= 400 && d.Status < 500:
			return "rejected", d.Status
		}
	}
	return "retry", 0
}

var notStarted = false

// report is what the server gets: the same bytes every time that a result is sent again.
func report(current *entry) Result {
	result := current.Result
	if current.Offer.Attempt == 0 {
		result.RetryDisposition = "" // the server does not know attempts
		return result
	}
	result.Reservation = current.Offer.Reservation
	if result.RetryDisposition != "" {
		result.MutationStarted = &notStarted
	}
	return result
}

func (e Engine) publish(ctx context.Context, current *entry) error {
	result := report(current)
	backoff := e.Backoff
	if backoff == nil {
		backoff = defaultBackoff
	}
	var last error
	for attempt := 0; ; attempt++ {
		err := e.Server.Report(ctx, result)
		class, status := classify(err)
		switch class {
		case "delivered":
			if err := os.Rename(e.Journal, statePath(e.dir(), "last-result-go.json")); err != nil {
				return fmt.Errorf("archive acknowledged result: %w", err)
			}
			return nil
		case "rejected":
			archive := statePath(e.dir(), fmt.Sprintf("rejected-%s-%d.json", result.ID, e.Now().UnixNano()))
			if err := os.Rename(e.Journal, archive); err != nil {
				return err
			}
			writeDiagnostic(e.dir(), Diagnostic{ID: result.ID, Status: status, State: result.State})
			pruneArchives(e.dir(), keepRejected, keepRejectedBytes)
			return nil
		case "auth":
			return fmt.Errorf("%w: HTTP %d, check the agent token", ErrUndelivered, status)
		}
		last = err
		if attempt >= len(backoff) {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %v", ErrUndelivered, ctx.Err())
		case <-time.After(backoff[attempt]):
		}
	}
	return fmt.Errorf("%w: %v", ErrUndelivered, last)
}

// MaintenanceCheck reports whether local maintenance may proceed (exit codes as on Linux:
// 0 safe, 3 a mutation may be running, 5 unreadable journal or hold). It changes nothing.
func MaintenanceCheck(journal string, executorActive func() (bool, string), boot string, now time.Time) (int, map[string]any) {
	out := map[string]any{"journal": "none", "mutationActive": false}
	dir := filepath.Dir(journal)
	if h, err := ReadHold(dir); err != nil {
		out["error"] = "hold unreadable"
		return 5, out
	} else if h != nil {
		out["hold"] = h.Code
	}
	current, err := load(journal)
	if err != nil {
		out["error"] = "invalid job journal"
		return 5, out
	}
	if active, why := executorActive(); active {
		out["mutationActive"], out["reason"] = true, why
		return 3, out
	}
	if current != nil {
		out["journal"], out["job"] = current.Phase, current.Offer.ID
		if current.Phase == "executing" && current.ExecutorLaunched > 0 && now.Sub(time.UnixMilli(current.ExecutorLaunched)) < executorStartWait {
			out["mutationActive"], out["reason"] = true, "execute worker starting"
			return 3, out
		}
	}
	// The host may go down at any moment: no upgrade, repair or removal starts now.
	if pending, why := RestartPending(dir, boot); pending {
		out["mutationActive"], out["restartPending"], out["reason"] = true, true, why
		return 3, out
	}
	return 0, out
}
