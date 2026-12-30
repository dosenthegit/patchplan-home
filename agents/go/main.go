// Patchplan Go Linux agent: an experimental, dependency-light runtime for Linux.
// It intentionally uses the existing /api/runner protocol and Linux package tools.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	
	"encoding/base64"
	
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
 "slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"os/user"
)

// Keep this aligned with the application version until Go runtime releases are
// published independently by the server.
var version = "3.4.1"

var (
	configPath = "/etc/patchplan-home-agent/runner.json"
	stateDir   = "/var/lib/patchplan-home-agent"
	packageRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:-]{0,119}$`)
	aptRE      = regexp.MustCompile(`^([^ /]+)/([^ ]+) ([^ ]+) ([^ ]+) \[upgradable from: ([^]]+)\]`)
	aptPolicyRepoRE = regexp.MustCompile(`^\s*\d+\s+(https?://\S+)\s+(\S+)\s+\S+ Packages\s*$`)
	aptPolicyVersionRE = regexp.MustCompile(`^\s*(?:\*\*\*\s+)?(\S+)\s+\d+\s*$`)
	aptPolicyPackageRE = regexp.MustCompile(`^(?:Package: (\S+)|([^\s:]+(?::[^\s:]+)?):)\s*$`)
	dnfRepoRE = regexp.MustCompile(`^\s*(\S+)\s{2,}(.+?)\s{2,}(enabled|disabled)\s*$`)
	errAgentRemoved = errors.New("Patchplan agent was removed")
)

type config struct {
	URL       string `json:"url"`
	Token     string `json:"token"`
	AllowHTTP bool   `json:"allowHttp"`
	Init      string `json:"init"`
	CAFile    string `json:"caFile"`
	ClientCert string `json:"clientCert"`
	ClientKey  string `json:"clientKey"`
 Profile string `json:"profile"`
 AllowPatchAll *bool `json:"allowPatchAll"`
 AllowPatch *bool `json:"allowPatch"`
 AllowReboot *bool `json:"allowReboot"`
 AllowRemoval *bool `json:"allowRemoval"`
 AllowAgentUpdate *bool `json:"allowAgentUpdate"`
}

type result struct {
	State     string `json:"state"`
	Message   string `json:"message"`
 Code string `json:"code,omitempty"`
	Installed string `json:"installed,omitempty"`
	PackageOutput string `json:"packageOutput,omitempty"`
	Reboot    bool   `json:"reboot,omitempty"`
	RetryDisposition string `json:"retryDisposition,omitempty"`
	// Evidence for the server, beside the text for people: every package that the job changed, and what became of
	// each package that it named.
	Changes *changeList `json:"changes,omitempty"`
	Outcomes []outcome `json:"outcomes,omitempty"`
}

type job struct {
	ID          string   `json:"id"`
	Action      string   `json:"action"`
	Packages    []string `json:"packages"`
	Excluded    []string `json:"excluded"`
	Deadline    int64    `json:"deadline"`
	Reservation string   `json:"reservation"`
	// Set by a server that gives every attempt its own ID (jobAttemptsV1). Fixed for the life of the job.
	Attempt     int      `json:"attempt,omitempty"`
	// The versions that this job is for, by package name. They are only compared with the offers of this host.
	Versions map[string]string `json:"versions,omitempty"`
	// What the user has approved: "latest", "exact" or "all" (latest.go). Empty from a server before 3.4.1.
	Intent string `json:"intent,omitempty"`
	// Where the updates of this job may come from, by package name (sourceLines).
	Sources map[string]string `json:"sources,omitempty"`
}

type journal struct {
	Schema  int    `json:"schema,omitempty"`
	ID      string `json:"id"`
	Phase   string `json:"phase"`
	Boot    string `json:"boot,omitempty"`
	Started int64  `json:"started,omitempty"`
	Job     *job   `json:"job,omitempty"`
	Result  result `json:"result,omitempty"`
	// Set and fsynced immediately before the package manager or restart command may start.
	MutationStarted  bool   `json:"mutationStarted,omitempty"`
	Executor         string `json:"executor,omitempty"`
	ExecutorLaunched int64  `json:"executorLaunched,omitempty"`
}

type systemInfo struct {
	Distro string `json:"distro,omitempty"`
	Manager string `json:"manager,omitempty"`
	Hostname string   `json:"hostname"`
	OS       string   `json:"os"`
	Version  string   `json:"version"`
	Kernel   string   `json:"kernel"`
	Arch     string   `json:"arch"`
	CPU      string   `json:"cpu"`
	Cores    int      `json:"cores"`
	RAM      uint64   `json:"ram"`
	Boot     int64    `json:"boot"`
	DiskName string   `json:"diskName"`
	DiskTotal uint64  `json:"diskTotal"`
	DiskFree uint64   `json:"diskFree"`
	IPs      []string `json:"ips"`
}

type update struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Current   string `json:"current"`
	Candidate string `json:"candidate"`
	Source    string `json:"source"`
	// Fingerprints of the addresses of the repositories behind Source. They reveal no address.
	Origin    string `json:"origin,omitempty"`
	Security  bool   `json:"security,omitempty"`
}

type installedPackage struct {
	Arch string `json:"arch,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	Maintainer string `json:"maintainer,omitempty"`
	Name      string `json:"name"`
	Installed string `json:"installed"`
	Latest    string `json:"latest,omitempty"`
	Comparison string `json:"comparison"`
	// Current: the package manager itself says that nothing newer is allowed here, and a repository has this version.
	Current bool `json:"current,omitempty"`
	// Held: a local administrator has locked the package.
	Held bool `json:"held,omitempty"`
}

type inventory struct {
	System            systemInfo        `json:"system"`
	Updates           []update          `json:"updates"`
	Repos             []map[string]string `json:"repos"`
	RepoPackages      map[string]any     `json:"repoPackages,omitempty"`
	Total             int               `json:"total"`
	UpdateState       string            `json:"updateState"`
	RepoState         string            `json:"repoState"`
	InstalledPackages map[string]any    `json:"installedPackages,omitempty"`
	PackageComparison bool              `json:"packageComparison"`
	Notes             []string          `json:"notes"`
	Truncated         bool              `json:"truncated"`
}

type repoPackage struct {
	Name string `json:"name"`
	Installed string `json:"installed"`
	Candidate string `json:"candidate"`
	Latest string `json:"latest"`
	LatestSource string `json:"latestSource"`
	Comparison string `json:"comparison"`
	InstalledRepos []int `json:"installedRepos"`
	UpdateRepos []int `json:"updateRepos"`
}

type packageEvidence struct {
	Distro       string     `json:"distro"`
	Release      string     `json:"release"`
	Arch         string     `json:"arch"`
	RunningKernel string    `json:"runningKernel"`
	Container    string     `json:"container"`
	State        string     `json:"state"`
	Packages     [][]string `json:"packages"`
}

type agent struct {
	cfg    config
	client *http.Client
}

func main() {
 _=os.Setenv("PATH","/usr/sbin:/usr/bin:/sbin:/bin")
	if len(os.Args)>1 && os.Args[1]=="--version" { fmt.Println("Patchplan Go agent",version); return }
	if len(os.Args)>1 && os.Args[1]=="--inventory" {
		snapshot,err:=collectInventory()
		if err!=nil { fatal(err) }
		trimInventory(&snapshot)
		if err=json.NewEncoder(os.Stdout).Encode(snapshot); err!=nil { fatal(err) }
		return
	}
	if len(os.Args)>1 && os.Args[1]=="--evidence" {
		evidence,err:=collectEvidence()
		if err!=nil { fatal(err) }
		if err=json.NewEncoder(os.Stdout).Encode(evidence); err!=nil { fatal(err) }
		return
	}
	if os.Geteuid() != 0 {
	fatal(errors.New("run the Linux agent as root"))
	}
	if len(os.Args)==3 && os.Args[1]=="--execute" { os.Exit(runExecutor(os.Args[2])) }
	if len(os.Args)>=2 && os.Args[1]=="--maintenance-check" && len(os.Args)<=3 && (len(os.Args)==2 || os.Args[2]=="--lock-held") { os.Exit(maintenanceCheck(stateDir,len(os.Args)==3)) }
	if len(os.Args)>=2 && os.Args[1]=="--release-hold" { os.Exit(releaseHold(stateDir,os.Args[2:])) }
	if len(os.Args)==2 && os.Args[1]=="--hold-status" {
		h,_:=readHold(stateDir); if h==nil { fmt.Println("No local mutation hold."); return }
		fmt.Printf("Local mutation hold: %s (job %s, since %s): %s\n",h.Code,h.Job,time.UnixMilli(h.Since).UTC().Format(time.RFC3339),h.Detail); return
	}
	loop := len(os.Args) > 1 && os.Args[1] == "--loop"
	for {
		code:=runMain()
		if code==2 { return }
		if code != 0 && !loop { os.Exit(code) }
		if !loop { return }
		time.Sleep(45 * time.Second)
	}
}

func runMain() int {
	syscall.Umask(0077)
	if err := os.MkdirAll(stateDir, 0700); err != nil { fmt.Fprintln(os.Stderr,"Patchplan Go agent:",err); return 1 }
	if st,e:=os.Lstat(stateDir);e!=nil||!st.IsDir()||st.Mode().Perm()&0077!=0||st.Sys().(*syscall.Stat_t).Uid!=0 {fmt.Fprintln(os.Stderr,"Unsafe agent state directory");return 1}
 lock, err := os.OpenFile(filepath.Join(stateDir, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil { fmt.Fprintln(os.Stderr,"Patchplan Go agent:",err); return 1 }
	defer lock.Close()
 if st,e:=lock.Stat();e!=nil||!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0||st.Sys().(*syscall.Stat_t).Uid!=0{return 1}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { return 0 }

	cfg, err := readConfig(configPath)
	if err != nil { fmt.Fprintln(os.Stderr,"Patchplan Go agent:",err); return 1 }
	a, err := newAgent(cfg)
	if err != nil { fmt.Fprintln(os.Stderr,"Patchplan Go agent:",err); return 1 }
	if err := a.work(); err != nil { if errors.Is(err,errAgentRemoved) { return 2 }; fmt.Fprintln(os.Stderr, "Patchplan Go agent:", err); return 1 }
	return 0
}

func fatal(err error) { fmt.Fprintln(os.Stderr, "Patchplan Go agent:", err); os.Exit(1) }

func readConfig(path string) (config, error) {
	var c config
	if err := validateConfigFile(path); err != nil {
		return c, err
	}
	b, err := os.ReadFile(path)
	if err != nil { return c, fmt.Errorf("read agent configuration: %w", err) }
	if err = tolerantDecode(b, &c, 65536); err != nil { return c, errors.New("agent configuration is invalid JSON or has duplicate keys") }
	u, err := url.Parse(c.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("server URL must be an origin without credentials, path, query or fragment")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (c.AllowHTTP || isLoopback(u.Hostname()))) {
		return c, errors.New("HTTPS is required; HTTP is allowed only for explicit test mode or loopback")
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(c.Token) { return c, errors.New("agent token is invalid") }
	return c, nil
}

func validateConfigFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("read agent configuration metadata: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || !ok || stat.Uid != 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("agent configuration must be a root-owned regular file with no group or world permissions")
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return errors.New("agent configuration directory could not be verified")
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || !ok || dirStat.Uid != 0 || dirInfo.Mode().Perm()&0022 != 0 {
		return errors.New("agent configuration directory must be a root-owned directory not writable by group or others")
	}
	return nil
}

// Only the separately provisioned guard can admit a mutating job.
func guardCode(op string,j *job,profile ...string)string{_,code:=guardCall(op,j,profile...);return code}
func guardCall(op string,j *job,profile ...string)([]byte,string){
 const path="/usr/local/libexec/patchplan-home-guard"
 for p:=path;;p=filepath.Dir(p){
  st,e:=os.Lstat(p);if e!=nil{if p==path&&errors.Is(e,os.ErrNotExist){return nil,"GUARD_NOT_INSTALLED"};return nil,"GUARD_POLICY_INVALID"}
  sys,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||sys.Uid!=0||st.Mode().Perm()&0022!=0||st.Mode()&os.ModeSymlink!=0||p==path&&!st.Mode().IsRegular()||p!=path&&!st.IsDir(){return nil,"GUARD_POLICY_INVALID"}
  if filepath.Dir(p)==p{break}
 }
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,path,"linux",op)
 cmd.Dir="/";cmd.Env=[]string{"LC_ALL=C"}
 if j!=nil{
  if len(profile)!=1{return nil,"LOCAL_POLICY_DENIED"}
  raw,e:=json.Marshal(map[string]any{"profile":profile[0],"id":j.ID,"action":j.Action,"deadline":j.Deadline,"packages":j.Packages,"excluded":j.Excluded})
  if e!=nil{return nil,"LOCAL_POLICY_DENIED"};cmd.Stdin=bytes.NewReader(raw)
 }
 out:=&bytes.Buffer{};cmd.Stdout=out
 err:=cmd.Run();if err==nil{return out.Bytes(),""}
 var exit *exec.ExitError
 if errors.As(err,&exit){switch exit.ExitCode(){
 case 10:return nil,"GUARD_POLICY_INVALID"
 case 11:return nil,"INTEGRITY_CHECK_FAILED"
 case 12:return nil,"OUTSIDE_MAINTENANCE_WINDOW"
 case 13:return nil,"START_WINDOW_EXPIRED"
 case 14:return nil,"PATCH_NOT_ALLOWED"
 case 15:return nil,"BULK_PATCH_NOT_ALLOWED"
 case 16:return nil,"REBOOT_NOT_ALLOWED"
 case 17:return nil,"APPROVAL_REQUIRED"
 case 18:return nil,"GUARD_REPLAY_OR_RATE_LIMIT"
 case 19:return nil,"GUARD_PROFILE_MISMATCH"
 case 20:return nil,"GUARD_JSON_INVALID"
 case 21:return nil,"GUARD_JOB_INVALID"
 case 22:return nil,"GUARD_PACKAGE_INVALID"
 case 23:return nil,"GUARD_TRANSPORT_FAILED"
 }}
 return nil,"GUARD_DENIED"
}

type guardStatus struct {
 Schema int `json:"schema"`
 Guard string `json:"guard"`
 Channel string `json:"channel"`
 Profile string `json:"profile"`
 Patch bool `json:"patch"`
 Bulk bool `json:"bulk"`
 Restart bool `json:"restart"`
}
var guardVersionPattern=regexp.MustCompile(`^\d{1,5}\.\d{1,5}\.\d{1,5}$`)
// localGuardStatus is what the server is told about this host's rights. It is information only:
// every job still needs its own admission.
func localGuardStatus(profile string)(guardStatus,string){
 raw,code:=guardCall("status",nil);if code!=""{return guardStatus{},code}
 return parseGuardStatus(raw,profile)
}
// guardRefusal asks Guard for the policy, the integrity of the installed files and the right for this job. It
// consumes nothing. The admission is another call.
var guardRefusal = func(c config,o job) string {
 local,code:=localGuardStatus(c.Profile)
 if code=="" {code=local.missingRight(o)}
 return code
}
var guardAdmit = func(o *job,profile string) string { return guardCode("admit",o,profile) }
func (s guardStatus) missingRight(j job) string {
 switch {
 case j.Action=="reboot"&&!s.Restart:return "REBOOT_NOT_ALLOWED"
 case j.Action=="reboot":return ""
 case !s.Patch:return "PATCH_NOT_ALLOWED"
 case len(j.Packages)==0&&!s.Bulk:return "BULK_PATCH_NOT_ALLOWED"
 }
 return ""
}
func parseGuardStatus(raw []byte,profile string)(guardStatus,string){
 var s guardStatus
 if strictDecode(raw,&s,4096)!=nil||s.Schema!=1||s.Channel!="linux"||!guardVersionPattern.MatchString(s.Guard){return guardStatus{},"GUARD_POLICY_INVALID"}
 if s.Profile!=profile{return guardStatus{},"GUARD_PROFILE_MISMATCH"}
 return s,""
}
func (c config) localDenial(o job,now int64)string{
 if !validOffer(o){return "LOCAL_POLICY_DENIED"}
 if now>=o.Deadline{return "START_WINDOW_EXPIRED"}
 if !strings.HasPrefix(c.URL,"https://")||c.Profile!="managed"&&c.Profile!="restricted"{return "LOCAL_POLICY_DENIED"}
 if !c.permits(o.Action){if o.Action=="reboot"{return "REBOOT_NOT_ALLOWED"};return "PATCH_NOT_ALLOWED"}
 if o.Action=="linux"&&len(o.Packages)==0&&(c.AllowPatchAll==nil||!*c.AllowPatchAll){return "BULK_PATCH_NOT_ALLOWED"}
 return ""
}
func (c config) permits(action string)bool{
 if !strings.HasPrefix(c.URL,"https://") || (c.Profile!="managed"&&c.Profile!="restricted"){return false}
 var flag *bool
 switch action{case "linux":flag=c.AllowPatch;case "reboot":flag=c.AllowReboot;default:return false}
 return flag!=nil&&*flag
}
func (c config) permitsJob(o job) bool {
 return validOffer(o) && c.permits(o.Action) && (o.Action != "linux" || len(o.Packages)>0 || c.AllowPatchAll!=nil && *c.AllowPatchAll)
}
func isLoopback(host string) bool { ip := net.ParseIP(host); return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback() }

func newAgent(c config) (*agent, error) {
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if c.ClientCert != "" {
		pair, err := tls.LoadX509KeyPair(c.ClientCert, c.ClientKey)
		if err != nil { return nil, fmt.Errorf("load client certificate: %w", err) }
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	}
	if c.CAFile != "" {
		if transport.TLSClientConfig == nil { transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12} }
		pem, err := os.ReadFile(c.CAFile); if err != nil { return nil, fmt.Errorf("read configured CA file: %w", err) }
		pool, err := x509.SystemCertPool(); if err != nil || pool == nil { pool = x509.NewCertPool() }
		if !pool.AppendCertsFromPEM(pem) { return nil, errors.New("configured CA file contains no usable certificates") }
		transport.TLSClientConfig.RootCAs = pool
	}
	return &agent{cfg:c, client:&http.Client{Transport:transport,Timeout:35*time.Second,CheckRedirect:func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (a *agent) request(ctx context.Context, endpoint string, payload any, out any) error {
	if m,ok:=payload.(map[string]any); ok && endpoint=="poll" && m["agentVersion"]!=nil {
        m["agentApi"]=1
  m["guardProfile"]="inventory";m["agentProfile"]="inventory"
  var local guardStatus
  if a.cfg.Profile=="managed"||a.cfg.Profile=="restricted"{
   m["agentProfile"]=a.cfg.Profile
   var code string
   if local,code=localGuardStatus(a.cfg.Profile);code!=""{m["guardStatus"]=code}else{m["guardProfile"]=local.Profile;m["guardVersion"]=local.Guard}
  }
  m["permissions"]=map[string]any{"account":"root","patch":local.Patch&&a.cfg.permits("linux"),"bulk":local.Bulk&&a.cfg.permitsJob(job{Action:"linux",Packages:[]string{}}),"reboot":local.Restart&&a.cfg.permits("reboot")}
 }
 body, err := json.Marshal(payload); if err != nil { return err }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.cfg.URL,"/")+"/api/runner/"+endpoint, bytes.NewReader(body)); if err != nil { return err }
	req.Header.Set("Content-Type","application/json")
	req.Header.Set("Authorization","Bearer "+a.cfg.Token)
	resp, err := a.client.Do(req); if err != nil { return err }; defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 262145)); if err != nil { return err }
	if len(raw)>262144 { return errors.New("server response exceeded 256 KiB") }
	if resp.StatusCode<200 || resp.StatusCode>=300 { return &httpError{Status:resp.StatusCode} }
	if out==nil { return nil }
	// Duplicate keys and case variants are rejected; unknown fields from newer servers are ignored.
	if err=tolerantDecode(raw,out,262144); err!=nil { return errors.New("server response was not valid JSON") }
	return nil
}

// httpError keeps the status so callers can tell permanent rejections from retryable errors.
type httpError struct{ Status int }
func (e *httpError) Error() string { return fmt.Sprintf("server returned HTTP %d",e.Status) }

func (a *agent) requestRetry(ctx context.Context, endpoint string, payload any, attempts int) error {
	var last error
	for attempt:=0;attempt<attempts;attempt++ {
		last=a.request(ctx,endpoint,payload,nil)
		if last==nil { return nil }
		if class,_:=classifyDelivery(last); class==rejected||class==authProblem { return last }
		if attempt+1<attempts {
			timer:=time.NewTimer(time.Duration(attempt+1)*time.Second)
			select { case <-ctx.Done(): timer.Stop(); return ctx.Err(); case <-timer.C: }
		}
	}
	return last
}

func agentChildEnvironment() []string {
	allowed:=map[string]bool{"PATH":true,"LC_ALL":true,"HTTP_PROXY":true,"HTTPS_PROXY":true,"NO_PROXY":true,
		"http_proxy":true,"https_proxy":true,"no_proxy":true,"SSL_CERT_FILE":true,"SSL_CERT_DIR":true}
	env:=[]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL=C"}
	for _,entry:=range os.Environ() { key,_,ok:=strings.Cut(entry,"="); if ok&&allowed[key]&&key!="PATH"&&key!="LC_ALL" { env=append(env,entry) } }
	return env
}

// work runs one agent cycle (Home 3.3.0). Order: recover local job state, report status and
// inventory, deliver results, and only then consider a new job. A persistent hold, an active
// executor or an undelivered result means no new job is claimed; inventory continues.
func (a *agent) work() error {
	journalPath := filepath.Join(stateDir,"pending.json")
	state,err:=a.recoverState(journalPath)
	if err!=nil { return err }
	var reply map[string]json.RawMessage
	payload:=map[string]any{"agentVersion":version,"trivyEvidence":true,"packageExceptions":true,"inventoryAttemptProtocol":true,"wantInstalledPackages":true,"wantRepoPackages":detectManager()=="apt-get","reserveJob":true}
	// With the restricted profile a local signature is bound to one job ID that is known beforehand. Such a
	// host keeps one ID for the job and gets no automatic retry.
	if a.cfg.Profile!="restricted" { payload["jobAttemptsV1"]=true }
	payload["jobVersionsV1"]=true // this agent compares the versions of a job with its own scan
	payload["jobIntentV1"]=true // and it can find the latest allowed versions of named packages itself
	// Home releases are chosen and installed exclusively by a local administrator.
	if state.journalInvalid { payload["agentRecovery"]=map[string]bool{"journalInvalid":true} }
	payload["localHold"]=state.holdStatus()
	if d:=readDiagnostic(stateDir); d!=nil { payload["deliveryDiagnostic"]=d }
	if err:=a.request(context.Background(),"poll",payload,&reply); err!=nil { return err }
	if payload["deliveryDiagnostic"]!=nil { _=os.Remove(statePath(stateDir,"diagnostic.json")) }
	delete(payload,"agentRecovery"); delete(payload,"deliveryDiagnostic")
	var due bool; _=json.Unmarshal(reply["inventoryDue"],&due)
	hasJob:=len(reply["job"])>0&&string(reply["job"])!="null"
	hasRemoval:=len(reply["removal"])>0&&string(reply["removal"])!="null"

 if due&&!hasJob&&!hasRemoval {
		var attempt string
		_ = json.Unmarshal(reply["inventoryAttempt"], &attempt)
		if attempt != "" {
			var start struct { Accepted bool `json:"inventoryStartAccepted"` }
			if err := a.request(context.Background(),"poll",map[string]string{"inventoryStart":attempt},&start); err != nil { return err }
			if !start.Accepted { return nil }
			payload["inventoryAttempt"]=attempt
		}
		snapshot,err:=collectInventoryAsScanUser(); if err!=nil {
			failurePayload:=map[string]any{"agentVersion":version,"inventoryFailure":"Local inventory could not complete","trivyEvidence":true,"localHold":state.holdStatus()}
			if attempt!="" { failurePayload["inventoryAttempt"]=attempt }
			var failureReply map[string]json.RawMessage
			if reportErr:=a.request(context.Background(),"poll",failurePayload,&failureReply); reportErr!=nil {
				return fmt.Errorf("collect inventory: %w; could not report scan failure: %v",err,reportErr)
			}
			return fmt.Errorf("collect inventory: %w",err)
		}
		payload["inventory"]=snapshot
		if err=a.request(context.Background(),"poll",payload,&reply); err!=nil { return err }
		var superseded bool; _=json.Unmarshal(reply["inventorySuperseded"],&superseded); if superseded { return nil };
		var accepted bool; raw,reported:=reply["inventoryAccepted"]; if !reported||json.Unmarshal(raw,&accepted)!=nil||!accepted { return errors.New("Patchplan rejected the Linux inventory report") }
	}
	var removal struct { ID string `json:"id"` }
	if raw:=reply["removal"]; len(raw)>0 && string(raw)!="null" {
		if err:=tolerantDecode(raw,&removal,4096); err!=nil || !uuidPattern.MatchString(removal.ID) { return errors.New("server returned an invalid host removal request") }
		return errors.New("remote removal disabled")
 }
 var trivyDue bool; _=json.Unmarshal(reply["trivyDue"],&trivyDue)
	var trivyMode string; _=json.Unmarshal(reply["trivyMode"],&trivyMode)
	if trivyDue && trivyMode=="central" { if err:=a.collectTrivyEvidence(); err!=nil { return fmt.Errorf("central Trivy evidence: %w",err) } }
	var offered *job
	if raw:=reply["job"]; len(raw)>0 && string(raw)!="null" { var j job; if err:=tolerantDecode(raw,&j,262144); err!=nil { return errors.New("server returned an invalid job") }; offered=&j }
	if offered==nil { return nil }
	if state.blocksNewWork() {
		// Do not claim: the reservation expires on the server. A 3.3.0 server does not offer
		// work while a hold is reported; older servers re-offer until the window closes.
		fmt.Fprintln(os.Stderr,"Patchplan Go agent: offered job not claimed because of local state:",state.reason())
		return nil
	}
	var intents bool; _=json.Unmarshal(reply["jobIntentV1"],&intents)
	if intents && offered.Action=="linux" && offered.Intent=="" { return errors.New("the server sent a job without saying what was approved") }
 if !validOffer(*offered){return errors.New("invalid or unbounded maintenance offer")}
	if !uuidPattern.MatchString(offered.ID) || offered.Action!="linux" && offered.Action!="reboot" || offered.Deadline<=0 || offered.Attempt<0 || offered.Attempt>6 { return errors.New("server returned an invalid job identifier, action or deadline") }
	if offered.Reservation=="" { return errors.New("server offered work without the requested reservation") }
	if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(offered.Reservation) { return errors.New("server returned an invalid job reservation") }
	if err:=saveJournal(journalPath,journal{Schema:journalSchema,ID:offered.ID,Phase:"claiming",Job:offered}); err!=nil { return err }
	var claim map[string]bool
	if err:=a.request(context.Background(),"poll",map[string]any{"claim":map[string]string{"id":offered.ID,"reservation":offered.Reservation}},&claim); err!=nil { return err }
	if !claim["accepted"] { _=os.Remove(journalPath); return syncDir(stateDir) }
	if err:=a.execute(journalPath,offered); err!=nil && !errors.Is(err,errUndelivered) { return err }
	return nil
}

// execute runs a claimed job. The executing journal and active marker are durable before the
// Guard admission and before anything can change the system.
func (a *agent) execute(journalPath string,offered *job) error {
	dir:=filepath.Dir(journalPath)
	boot:=bootID()
	entry:=journal{Schema:journalSchema,ID:offered.ID,Phase:"executing",Job:offered,Boot:boot,Started:time.Now().Unix()}
	if err:=saveJournal(journalPath,entry); err!=nil { return err }
	if err:=writeActive(dir,offered.ID); err!=nil { return err }
	// Deadline applies only before start (validation failures before mutation are "action").
	denial:=a.cfg.localDenial(*offered,time.Now().UnixMilli())
	var refused *result
	if denial==""&&offered.Action=="linux" {
		// Local policy and integrity first. Then a busy package manager costs no admission.
		if denial=guardRefusal(a.cfg,*offered); denial=="" { refused=refusalFor(*offered) }
	}
	if denial==""&&refused==nil{denial=guardAdmit(offered,a.cfg.Profile)}
	switch {
	case denial!="":
		entry.Result=result{State:"action",Code:denial,Message:"Remote maintenance denied: "+denial}
	case refused!=nil:
		entry.Result=*refused
	case time.Now().UnixMilli()>=offered.Deadline:
		entry.Result=result{State:"action",Code:"START_WINDOW_EXPIRED",Message:"The start window expired before the agent could start the job."}
	case offered.Action=="reboot" && boot=="":
		entry.Result=result{State:"action",Code:"RESTART_FAILED",Message:"Restart not requested because the current boot ID could not be read."}
	case offered.Action=="reboot":
		entry.Phase="reboot"; entry.MutationStarted=true
		if err:=saveJournal(journalPath,entry); err!=nil { return err }
		cmd:=[]string{"shutdown","-r","+1","Scheduled Patchplan restart"}; if a.cfg.Init=="openrc" { cmd=[]string{"/sbin/reboot"} }
		if _,err:=runCommand(cmd,30*time.Second); err!=nil {
			// A command that failed has not restarted the host; nothing else changed. After a timeout
			// the request may have been accepted: the journal stays open and the boot ID decides.
			if errors.Is(err,context.DeadlineExceeded) { return nil }
			entry.Phase="executing"
			entry.Result=result{State:"failed",Code:"RESTART_FAILED",Message:"Could not schedule restart: "+safeError(err)}
		} else { return nil }
	default:
		if refused=refusalFor(*offered); refused!=nil { entry.Result=*refused; break }
		entry.MutationStarted=true; entry.ExecutorLaunched=time.Now().UnixMilli()
		if systemdAvailable() { entry.Executor=executorUnit(offered.ID) }
		if err:=saveJournal(journalPath,entry); err!=nil { return err }
		unit,err:=launchExecutor(offered.ID)
		if err!=nil {
			// systemd-run can fail after creating the unit; only a provably absent executor
			// counts as "not started". Otherwise the normal recovery decides.
			time.Sleep(2*time.Second)
			if active,_:=executorActive(dir,journal{Executor:entry.Executor}); !active {
				if r,_:=readExecutorResult(dir,offered.ID); r==nil {
					entry.MutationStarted=false; entry.Executor=""
					entry.Result=result{State:"action",Code:"EXECUTOR_START_FAILED",Message:"The local executor could not be started: "+safeError(err)}
					break
				}
			}
		}
		// The running executor reads this journal: write it again only if something changed.
		if entry.Executor!=unit { entry.Executor=unit; if err:=saveJournal(journalPath,entry); err!=nil { return err } }
		return a.observe(journalPath,entry)
	}
	if err:=saveResult(journalPath,&entry); err!=nil { return err }
	_,err:=a.deliver(journalPath,entry)
	return err
}

// observe waits a bounded time for the executor. It never kills it and never reads its pipes.
func (a *agent) observe(journalPath string,entry journal) error {
	dir:=filepath.Dir(journalPath)
	deadline:=time.Now().Add(observeWindow)
	for {
		if r,ok:=readExecutorResult(dir,entry.ID); !ok || r!=nil {
			return a.finishExecuting(journalPath,entry)
		}
		if active,_:=executorActive(dir,entry); !active { return a.finishExecuting(journalPath,entry) }
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr,"Patchplan Go agent: package operation still running after the observation window; monitoring continues")
			return nil
		}
		time.Sleep(observeInterval)
	}
}

var observeWindow = 10*time.Minute
var observeInterval = 2*time.Second

// finishExecuting turns an executing journal into a result once the executor is not active.
func (a *agent) finishExecuting(journalPath string,entry journal) error {
	dir:=filepath.Dir(journalPath)
	r,ok:=readExecutorResult(dir,entry.ID)
	switch {
	case !ok:
		entry.Result=result{State:"unknown",Code:"OUTCOME_UNKNOWN",Message:"The executor result could not be read. Verify package status on the host."}
	case r!=nil:
		entry.Result=*r
	default:
		entry.Result=result{State:"unknown",Code:"OUTCOME_UNKNOWN",Message:"The package operation ended without a recorded result. Verify package status on the host."}
	}
	if err:=saveResult(journalPath,&entry); err!=nil { return err }
	_,err:=a.deliver(journalPath,entry)
	return err
}

// localState summarises what blocks new work after recovery.
type localState struct {
	persistent *hold
	active bool
	activeWhy string
	activeJob string
	undelivered bool
	journalInvalid bool
}
func (s localState) blocksNewWork() bool { return s.persistent!=nil||s.active||s.undelivered }
func (s localState) reason() string {
	switch { case s.persistent!=nil: return s.persistent.Code; case s.active: return holdExecutorActive+" ("+s.activeWhy+")"; case s.undelivered: return holdResultUndelivered }
	return ""
}
// holdStatus is the advisory status sent to the server (nil = no hold).
func (s localState) holdStatus() any {
	switch {
	case s.persistent!=nil:
		return map[string]any{"code":s.persistent.Code,"since":s.persistent.Since,"job":s.persistent.Job}
	case s.active:
		return map[string]any{"code":holdExecutorActive,"since":time.Now().UnixMilli(),"job":s.activeJob}
	case s.undelivered:
		return map[string]any{"code":holdResultUndelivered,"since":time.Now().UnixMilli()}
	}
	return nil
}

// recoverState handles every journal phase without re-running anything.
func (a *agent) recoverState(journalPath string) (localState,error) {
	dir:=filepath.Dir(journalPath)
	var s localState
	entry,err:=loadJournal(journalPath)
	if err!=nil && !errors.Is(err,os.ErrNotExist) {
		if _,statErr:=os.Lstat(journalPath); statErr==nil {
			if herr:=ensureHold(dir,holdJournalQuarantined,"","The job journal was invalid and has been preserved for review."); herr!=nil { return s,herr }
			if qerr:=quarantineJournal(journalPath); qerr!=nil { return s,fmt.Errorf("agent job journal is invalid and could not be preserved: %w",qerr) }
			s.journalInvalid=true
		} else { return s,fmt.Errorf("read pending job journal: %w",err) }
	}
	if h,_:=readHold(dir); h==nil { pruneArchives(dir,keepRejected,keepRejectedBytes) } // evidence of holds released since then
	if entry==nil && !s.journalInvalid {
		// A started job must never look like a clean state.
		if active,ok:=readActive(dir); !ok || active!=nil {
			id:=""; if active!=nil { id=active.ID }
			if err:=ensureHold(dir,holdJournalMissing,id,"An active job marker exists but its journal is missing."); err!=nil { return s,err }
		}
		if r,ok:=readExecutorResult(dir,""); !ok || r!=nil {
			if _,statErr:=os.Lstat(statePath(dir,"executor-result.json")); statErr==nil {
				if err:=ensureHold(dir,holdJournalMissing,"","An executor result exists without a journal."); err!=nil { return s,err }
			}
		}
	}
	if entry!=nil {
		if err:=a.resume(journalPath,*entry); err!=nil {
			if errors.Is(err,errStillActive) { s.active=true; s.activeJob=entry.ID; s.activeWhy="executor or package manager active" } else if errors.Is(err,errUndelivered) { s.undelivered=true } else { return s,err }
		}
	}
	s.persistent,_=readHold(dir)
	// The restart that was given up on has happened after all: nothing is left to decide.
	if h:=s.persistent; h!=nil && h.Code==holdRestart && bootChanged(h.Boot,bootID()) {
		if err:=os.Remove(statePath(dir,"hold.json")); err!=nil { return s,err }
		s.persistent=nil
	}
	// H-11: while an upgrade marker exists the installed files may belong to either release.
	// Claim nothing until the local tool finished or rolled back the upgrade; inventory continues.
	if s.persistent==nil {
		if _,err:=os.Lstat(statePath(dir,"upgrade.json")); err==nil {
			s.persistent=&hold{Schema:1,Code:holdUpgradeIncomplete,Since:time.Now().UnixMilli(),Detail:"An upgrade was interrupted; run patchplan-home-maint repair."}
		}
	}
	return s,nil
}

var errStillActive = errors.New("package operation still active")
var errUndelivered = errors.New("result not yet delivered")


func quarantineJournal(path string) error {
	archived:=fmt.Sprintf("%s.invalid-%d",path,time.Now().UnixNano())
	if err:=os.Rename(path,archived); err!=nil { return err }
	return syncDir(filepath.Dir(path))
}

func collectInventoryAsScanUser() (inventory,error) {
	manager:=detectManager()
	_,refreshErr:=refreshIndexes(manager)
	uid,gid,err:=scanAccountIDs(); if err!=nil { return inventory{},err }
	home,err:=os.MkdirTemp("/tmp","patchplan-go-scan-"); if err!=nil { return inventory{},err }; defer os.RemoveAll(home)
	if err=os.Chown(home,int(uid),int(gid)); err!=nil { return inventory{},err }
	exe,err:=os.Executable(); if err!=nil { return inventory{},err }
	if exe == "/usr/local/lib/patchplan-home-agent-go/patchplan-agent" {
		if err := ensureScanExecutable(exe); err != nil {
			return inventory{}, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd:=exec.CommandContext(ctx,exe,"--inventory"); cmd.Dir="/"; cmd.Env=[]string{"HOME="+home,"TMPDIR="+home,"XDG_CACHE_HOME="+home,"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL=C","PATCHPLAN_INDEX_FRESH="+strconv.FormatBool(refreshErr==nil)}
	cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:uid,Gid:gid,Groups:[]uint32{}}}
	var output bytes.Buffer; cmd.Stdout=&output; var stderr bytes.Buffer; cmd.Stderr=&stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return inventory{}, fmt.Errorf("unprivileged inventory scan timed out: %w", ctx.Err())
		}
		return inventory{}, fmt.Errorf("unprivileged inventory scan failed: %w", err)
	}
	if output.Len()>950000 { return inventory{},errors.New("inventory exceeded the 950 KiB transport limit") }
	var snapshot inventory; if err=json.Unmarshal(output.Bytes(),&snapshot); err!=nil { return inventory{},errors.New("inventory helper returned invalid JSON") }; trimInventory(&snapshot); return snapshot,nil
}

// Migration under UMask=0077 may have created the runtime directory with
// mode 0700. Allow the scan account to traverse it and execute the binary.
func ensureScanExecutable(executable string) error {
	for _, path := range []string{filepath.Dir(executable), executable} {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect inventory runtime path: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		expectedType := info.Mode().IsRegular()
		if path != executable {
			expectedType = info.IsDir()
		}
		mode := info.Mode()
		if !ok || stat.Uid != 0 || !expectedType || mode&(os.ModeSetuid|os.ModeSetgid|0022) != 0 {
			return fmt.Errorf("unsafe ownership, type or permissions on inventory runtime path %s", path)
		}
		if mode.Perm()&0001 == 0 {return errors.New("administrator must restore executable permissions")}
	}
	return nil
}

func scanAccountIDs() (uint32,uint32,error) {
	account,err:=user.Lookup("patchplan-home-scan"); if err!=nil { return 0,0,errors.New("the unprivileged patchplan-home-scan account is required for inventory collection") }
	uid,uidErr:=strconv.ParseUint(account.Uid,10,32); gid,gidErr:=strconv.ParseUint(account.Gid,10,32)
	if uidErr!=nil||gidErr!=nil||uid==0||gid==0 { return 0,0,errors.New("the inventory account must have non-root numeric IDs") }
	passwd,err:=os.ReadFile("/etc/passwd"); if err!=nil { return 0,0,errors.New("could not verify the inventory account shell") }
	shell:=""; for _,line:=range strings.Split(string(passwd),"\n") { fields:=strings.Split(line,":"); if len(fields)==7&&fields[0]=="patchplan-home-scan" { shell=fields[6]; break } }
	if base:=filepath.Base(shell); base!="nologin"&&base!="false" { return 0,0,errors.New("the inventory account must not have an interactive login shell") }
	return uint32(uid),uint32(gid),nil
}

func trimInventory(snapshot *inventory) {
	for {
		data,err:=json.Marshal(snapshot); if err!=nil||len(data)<=900000 { return }
		trimmed:=false
		trimmed = trimRows(snapshot.RepoPackages) || trimmed
		trimmed = trimRows(snapshot.InstalledPackages) || trimmed
		if !trimmed && len(snapshot.Updates)>0 { snapshot.Updates=snapshot.Updates[:len(snapshot.Updates)/2]; snapshot.Truncated=true; if snapshot.UpdateState!="error" { snapshot.UpdateState="partial" }; trimmed=true }
		if !trimmed { snapshot.Notes=append(snapshot.Notes,"Inventory details were limited to fit the secure agent report size."); snapshot.Repos=nil; snapshot.InstalledPackages=nil; snapshot.RepoPackages=nil; return }
		snapshot.Truncated=true
	}
}

func trimRows(section map[string]any) bool {
	if len(section)==0 { return false }
	switch rows:=section["rows"].(type) {
	case []any:
		if len(rows)==0 { return false }; section["rows"]=rows[:len(rows)/2]
	case []repoPackage:
		if len(rows)==0 { return false }; section["rows"]=rows[:len(rows)/2]
	case []installedPackage:
		if len(rows)==0 { return false }; section["rows"]=rows[:len(rows)/2]
	default:
		return false
	}
	if section["state"]=="ok" { section["state"]="partial" }
	return true
}

func refreshIndexes(manager string) (string,error) {
	var args []string
	switch manager {
	case "apt-get": args=[]string{"apt-get","-o","APT::Update::Error-Mode=any","-o","Acquire::Retries=0","update"}
	case "apk": args=[]string{"apk","update"}
	case "dnf","dnf5": args=[]string{manager,"-q","--setopt=timeout=15","--setopt=retries=1","--refresh","makecache"}
	case "zypper": args=[]string{"zypper","--non-interactive","refresh"}
	default: return "",errors.New("unsupported package manager")
	}
	return runCommand(args,90*time.Second)
}

func (a *agent) collectTrivyEvidence() error {
	var claim struct { ID string `json:"id"` }
	if err:=a.request(context.Background(),"poll",map[string]any{"trivy":map[string]string{"action":"claim"}},&claim); err!=nil { return err }
	if claim.ID=="" { return nil }
	// This is read-only access to the package database. The agent already runs
	// as root for package management; several RPM database layouts are not
	// readable by the restricted inventory account.
	evidence,err:=collectEvidence(); if err!=nil {
		fmt.Fprintln(os.Stderr,"Patchplan Trivy evidence collection:",safeError(err))
		evidence=packageEvidence{State:"failed",Packages:[][]string{}}
	}
	for {
		doc,marshalErr:=json.Marshal(evidence); if marshalErr!=nil { return marshalErr }
		var packed bytes.Buffer; zw:=gzip.NewWriter(&packed); _,_=zw.Write(doc); if err=zw.Close(); err!=nil { return err }
		encoded:=base64.StdEncoding.EncodeToString(packed.Bytes())
		if len(encoded)<=960000 && len(doc)<=8*1024*1024 {
			ctx,cancel:=context.WithTimeout(context.Background(),3*time.Minute)
			defer cancel()
			return a.requestRetry(ctx,"poll",map[string]any{"trivy":map[string]any{"action":"evidence","id":claim.ID,"evidence":encoded}},5)
		}
		evidence.State="partial"
		if len(evidence.Packages)==0 { return errors.New("package evidence exceeds the server limit") }
		evidence.Packages=evidence.Packages[:len(evidence.Packages)/2]
	}
}

func collectEvidence() (packageEvidence,error) {
	e:=packageEvidence{State:"complete",Packages:[][]string{}}
	release,err:=os.ReadFile("/etc/os-release"); if err!=nil { return e,err }
	fields:=map[string]string{}; for _,line:=range strings.Split(string(release),"\n") { k,v,ok:=strings.Cut(line,"="); if ok { fields[k]=strings.Trim(strings.Trim(v,"\""),"'") } }
	e.Distro=fields["ID"]; e.Release=fields["VERSION_ID"]; e.Arch,_=runCommand([]string{"uname","-m"},5*time.Second); e.Arch=strings.TrimSpace(e.Arch); e.RunningKernel,_=runCommand([]string{"uname","-r"},5*time.Second); e.RunningKernel=strings.TrimSpace(e.RunningKernel)
	e.Container=detectContainer()
	switch e.Distro {
	case "debian","ubuntu","linuxmint":
		out,runErr:=runCommand([]string{"dpkg-query","-W","-f=${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n"},90*time.Second); if runErr!=nil { return e,runErr }
		for _,line:=range strings.Split(out,"\n") { f:=strings.Split(line,"\t"); if len(f)<6||f[0]!="installed" { continue }; name,ver,arch,src,srcver:=f[1],f[2],f[3],f[4],f[5]; epoch,sourceVersion,sourceRelease:=splitSourceVersion(srcver); if src=="" { src=name }; e.Packages=append(e.Packages,[]string{name,ver,arch,src,sourceVersion,sourceRelease,epoch}) }
	case "alpine":
		content,readErr:=os.ReadFile("/lib/apk/db/installed"); if readErr!=nil { return e,readErr }; for _,entry:=range strings.Split(string(content),"\n\n") { f:=map[string]string{}; for _,line:=range strings.Split(entry,"\n") { if k,v,ok:=strings.Cut(line,":"); ok { f[k]=v } }; if f["P"]!=""&&f["V"]!=""&&f["A"]!="" { source:=f["o"]; if source=="" { source=f["P"] }; e.Packages=append(e.Packages,[]string{f["P"],f["V"],f["A"],source,f["V"],"",""}) } }
	case "rhel","rocky","almalinux","opensuse-leap","fedora","centos","ol","amzn":
		out,runErr:=runCommand([]string{"rpm","-qa","--qf","%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"},90*time.Second); if runErr!=nil { return e,runErr }; for _,line:=range strings.Split(out,"\n") { f:=strings.Split(line,"\t"); if len(f)<4||f[0]=="gpg-pubkey" { continue }; source:=strings.TrimSuffix(f[3],".src.rpm"); parts:=strings.Split(source,"-"); if strings.HasSuffix(f[3],".src.rpm")&&len(parts)>=3 { src:=strings.Join(parts[:len(parts)-2],"-"); e.Packages=append(e.Packages,[]string{f[0],strings.TrimPrefix(f[1],"0:"),f[2],src,parts[len(parts)-2],parts[len(parts)-1],strings.SplitN(f[1],":",2)[0]}) } else { e.State="partial"; e.Packages=append(e.Packages,[]string{f[0],strings.TrimPrefix(f[1],"0:"),f[2],"","","",""}) } }
	default:
		e.State="unsupported"
	}
	if len(e.Packages)>20000 { e.State="partial"; e.Packages=e.Packages[:20000] }
	return e,nil
}

func splitSourceVersion(value string) (string,string,string) {
	epoch:=""; if before,after,ok:=strings.Cut(value,":"); ok { if _,err:=strconv.ParseUint(before,10,32); err==nil { epoch=before; value=after } }
	if dash:=strings.LastIndex(value,"-"); dash>0 { return epoch,value[:dash],value[dash+1:] }; return epoch,value,""
}

func detectContainer() string {
	if _,err:=os.Stat("/run/.containerenv"); err==nil { return "podman" }
	if b,err:=os.ReadFile("/run/systemd/container"); err==nil { v:=strings.TrimSpace(string(b)); if v=="lxc"||v=="docker"||v=="podman" { return v }; if v!="" { return "container" } }
	if _,err:=os.Stat("/proc/vz"); err==nil { return "container" }
	for _,path:=range []string{"/proc/1/cgroup","/proc/1/mountinfo","/proc/self/mountinfo"} { b,_:=os.ReadFile(path); s:=strings.ToLower(string(b)); if strings.Contains(s,"lxc") { return "lxc" }; if strings.Contains(s,"podman") { return "podman" }; if strings.Contains(s,"docker") { return "docker" }; if strings.Contains(s,"kubepods")||strings.Contains(s,"containerd")||strings.Contains(s,"crio") { return "container" } }
	if _,err:=exec.LookPath("systemd-detect-virt"); err==nil { if out,e:=runCommand([]string{"systemd-detect-virt","--container"},2*time.Second); e==nil { v:=strings.TrimSpace(out); if v=="lxc"||v=="docker"||v=="podman" { return v }; if v!=""&&v!="none" { return "container" } } }
	return ""
}

// resume continues a journaled job. It never re-runs a job and never claims again.
// It returns errStillActive while an executor or package manager may still be running and
// errUndelivered while a result waits for a retry.
func (a *agent) resume(path string, entry journal) error {
	dir:=filepath.Dir(path)
	switch entry.Phase {
	case "claiming":
		// The executing journal is always written (fsync) before admission or execution, so a
		// claiming journal proves that nothing was started (H-04). Close it locally, offline.
		entry.Result=result{State:"action",Code:"CLAIM_ABANDONED",Message:"The claim was interrupted before execution; the job was not started."}
		if err:=saveResult(path,&entry); err!=nil { return err }
	case "reboot":
		if bootChanged(entry.Boot, bootID()) { entry.Result=result{State:"verified",Message:"A new boot ID was observed after the scheduled restart."} } else if time.Now().Unix()-entry.Started<600 { return nil } else { entry.Result=result{State:"unknown",Code:holdRestart,Message:"No new boot ID was observed within ten minutes. The restart may still happen."} }
		if err:=saveResult(path,&entry); err!=nil { return err }
	case "executing":
		if !entry.mutationPossible() {
			entry.Result=result{State:"action",Code:"INTERRUPTED_BEFORE_MUTATION",Message:"The agent stopped before the package operation started; nothing was executed."}
			if err:=saveResult(path,&entry); err!=nil { return err }
			break
		}
		if r,ok:=readExecutorResult(dir,entry.ID); ok && r==nil {
			if active,_:=executorActive(dir,entry); active { return errStillActive }
		}
		return a.finishExecuting(path,entry)
	case "result":
	default:
		return errors.New("pending job journal has an unknown state")
	}
	_,err:=a.deliver(path,entry)
	return err
}


// delivery outcome classes (N-08).
type delivery int
const (
	delivered delivery = iota
	retryLater
	authProblem
	rejected
)

func classifyDelivery(err error) (delivery,int) {
	if err==nil { return delivered,200 }
	var h *httpError
	if errors.As(err,&h) {
		switch {
		case h.Status==401||h.Status==403: return authProblem,h.Status
		case h.Status==408||h.Status==425||h.Status==429||h.Status>=500: return retryLater,h.Status
		case h.Status>=400: return rejected,h.Status
		}
	}
	return retryLater,0
}

var deliveryBackoff = []time.Duration{time.Second,2*time.Second,4*time.Second,8*time.Second}

// deliver sends the durable result. 2xx with ok: archive. 400/404 and other permanent protocol
// errors: archive locally with the reason (unknown results keep their hold) and continue.
// 401/403: keep the journal (credentials problem). 429/5xx/network: bounded retries, then keep.
// Returns errUndelivered when the journal stays pending; inventory continues meanwhile.
func (a *agent) deliver(path string,e journal) (delivery,error) {
	dir:=filepath.Dir(path)
	p:=map[string]any{"id":e.ID,"state":e.Result.State,"code":e.Result.Code,"message":"Local result: "+e.Result.State+" (see protected host logs for details)","installed":e.Result.Installed,"packageOutput":"","reboot":e.Result.Reboot}
	if e.Result.Changes!=nil { p["changes"]=e.Result.Changes }
	if e.Result.Outcomes!=nil { p["outcomes"]=e.Result.Outcomes }
	// The server takes 64 KiB. A result has to arrive; its list can say that it is not complete.
	if b,err:=jsonMarshal(p); err==nil && len(b)>60000 && e.Result.Changes!=nil { p["changes"]=changeList{Rows:[]change{}} }
	if e.Job!=nil && e.Job.Attempt>0 {
		p["reservation"]=e.Job.Reservation
		if e.Result.RetryDisposition!="" { p["retryDisposition"]=e.Result.RetryDisposition; p["mutationStarted"]=false }
	}
	var lastErr error
	for attempt:=0;;attempt++ {
		var ack map[string]bool
		err:=a.request(context.Background(),"report",p,&ack)
		if err==nil && !ack["ok"] { err=errors.New("server did not acknowledge the job result") }
		class,status:=classifyDelivery(err)
		if err!=nil && class==delivered { class=retryLater }
		switch class {
		case delivered:
			if ack["stale"] { fmt.Fprintln(os.Stderr,"PPH_RESULT_STALE: server already closed job",e.ID) }
			if ack["late"] { fmt.Fprintln(os.Stderr,"PPH_RESULT_LATE: server kept the result as evidence for job",e.ID) }
			if err:=os.Rename(path,statePath(dir,"last-result.json")); err!=nil { return retryLater,fmt.Errorf("archive acknowledged result: %w",err) }
			clearCompleted(dir)
			return delivered,syncDir(dir)
		case rejected:
			b,_:=jsonMarshal(map[string]any{"journal":e,"status":status,"rejectedAt":time.Now().UnixMilli(),"reason":"server rejected the result permanently"})
			archive:=statePath(dir,fmt.Sprintf("rejected-%s-%d.json",e.ID,time.Now().UnixNano()))
			if err:=writeAtomic(archive,b); err!=nil { return retryLater,err }
			writeDiagnostic(dir,deliveryDiagnostic{ID:e.ID,Status:status,State:e.Result.State})
			fmt.Fprintln(os.Stderr,"PPH_RESULT_REJECTED: HTTP",status,"job",e.ID,"archived as",filepath.Base(archive))
			if err:=os.Remove(path); err!=nil { return retryLater,err }
			pruneArchives(dir,keepRejected,keepRejectedBytes)
			clearCompleted(dir)
			return rejected,nil
		case authProblem:
			fmt.Fprintln(os.Stderr,"PPH_RESULT_AUTH: HTTP",status,"- the result stays journaled; check the agent token")
			return authProblem,errUndelivered
		}
		lastErr=err
		if attempt>=len(deliveryBackoff) { break }
		time.Sleep(deliveryBackoff[attempt])
	}
	fmt.Fprintln(os.Stderr,"Patchplan Go agent: result remains journaled:",safeError(lastErr))
	return retryLater,errUndelivered
}

func writeDiagnostic(dir string,d deliveryDiagnostic) {
	if b,err:=jsonMarshal(d); err==nil { _=writeAtomic(statePath(dir,"diagnostic.json"),b) }
}
func readDiagnostic(dir string) *deliveryDiagnostic {
	b,err:=readPrivate(statePath(dir,"diagnostic.json"),4096); if err!=nil { return nil }
	var d deliveryDiagnostic; if strictDecode(b,&d,4096)!=nil || !uuidPattern.MatchString(d.ID) { return nil }
	return &d
}

func saveJournal(path string,j journal) error {
	b,err:=json.Marshal(j); if err!=nil { return err }
	return writeAtomic(path,b)
}

func runCommand(args []string, timeout time.Duration) (string,error) {
	return runCommandEnv(args,timeout,nil)
}

// safePatchPackage uses the grammar shared with Guard (shared_strict.go, N-06).
func safePatchPackage(s string)bool{return linuxPackageName(s)}
func validOffer(o job)bool{
 for name,v:=range o.Versions{if !slices.Contains(o.Packages,name)||v==""||len(v)>360{return false}}
 if !validIntent(o){return false}
 if o.Action=="reboot"{return len(o.Packages)==0&&len(o.Excluded)==0}
 if o.Action!="linux"||o.Packages==nil||len(o.Packages)>50||len(o.Excluded)>2500{return false}
 for _,v:=range append(append([]string{},o.Packages...),o.Excluded...){if !safePatchPackage(v){return false}}
 return true
}
func packageArgs(args []string,limit int,patch bool)bool{
 if len(args)>limit{return false}
 for _,name:=range args{if patch&&!safePatchPackage(name)||!patch&&!packageRE.MatchString(name){return false}}
 return true
}
func exactPackages(manager string,args []string)bool{
 if len(args)==0||len(args)>100{return false}
 for _,arg:=range args{if !exactArg(manager,arg){return false}}
 return true
}
func authorizedCommand(argv []string)bool{
 if len(argv)==0{return false}
 n,a:=argv[0],argv[1:]
 eq:=func(v ...string)bool{return slices.Equal(a,v)}
 prefix:=func(v ...string)bool{return len(a)>=len(v)&&slices.Equal(a[:len(v)],v)}
 switch n{
 case "uname":return eq("-m")||eq("-r")
 case "ip":return eq("-j","address","show","up")
 case "systemd-detect-virt":return eq("--container")
 case "needs-restarting":return eq("-r")
 case "shutdown":return eq("-r","+1","Scheduled Patchplan restart")||eq("-c")
 case "systemctl":return len(a)==5&&a[0]=="show"&&a[1]=="-p"&&a[2]=="ActiveState"&&a[3]=="--value"&&regexp.MustCompile(unitPattern).MatchString(a[4])
 case "systemd-run":
  if len(a)<3||a[len(a)-2]!="--execute"||!uuidPattern.MatchString(a[len(a)-1]){return false}
  id:=a[len(a)-1];return slices.Equal(argv,executorRunArgs(executorUnit(id),id))
 case "dpkg":return eq("--audit")
 case "/sbin/reboot":return eq()
 case "dpkg-query":return eq("-W","-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${Architecture}\t${Maintainer}\n")||eq("-W","-f=${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n")
 case "rpm":return eq("-qa","--quiet")||eq("-qa","--qf","%{NAME}.%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n")||eq("-qa","--qf","%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n")
 case "apt":return eq("list","--upgradable")
 case "apt-cache":return prefix("policy")&&packageArgs(a[1:],200,false)
 case "apt-get":
  if eq("-o","APT::Update::Error-Mode=any","-o","Acquire::Retries=0","update")||eq("-o","APT::Update::Error-Mode=any","-o","Acquire::Retries=1","-o","Acquire::http::Timeout=15","-o","Acquire::https::Timeout=15","update"){return true}
  if len(a)>=2&&a[0]=="-o"&&regexp.MustCompile(`^Dir::Etc::preferences=/tmp/patchplan-apt-pins-[0-9]+$`).MatchString(a[1]){a=a[2:]}
  if !prefix("-y","-o","Dpkg::Options::=--force-confold","--no-remove"){return false};a=a[4:]
  if prefix(append(slices.Clone(aptFresh),"--only-upgrade","install","--")...){return exactPackages(n,a[7:])}
  return eq("upgrade")||prefix("--only-upgrade","install","--")&&len(a)>3&&packageArgs(a[3:],50,true)
 case "apk":
  if eq("update")||eq("--no-network","version","-v")||eq("info","-e","apk-tools"){return true}
  if prefix("--no-network","policy"){return len(a)>2&&packageArgs(a[2:],200,false)}
  if prefix("upgrade","--simulate","--"){return len(a)>3&&packageArgs(a[3:],50,true)}
  return eq("upgrade")||prefix("upgrade","--")&&len(a)>2&&packageArgs(a[2:],50,true)||prefix("upgrade","--no-self-upgrade","--ignore","--")&&len(a)>4&&packageArgs(a[4:],20000,true)
 case "zypper":
  return eq("--non-interactive","refresh")||eq("--non-interactive","--no-refresh","--xmlout","list-updates")||eq("--non-interactive","--no-refresh","--xmlout","repos","--uri")||
   eq("--non-interactive","--no-refresh","--xmlout","locks")||eq("--non-interactive","--no-refresh","--xmlout","search","--installed-only","--details","--type","package")||
   prefix("--non-interactive","--no-refresh","update")&&packageArgs(a[3:],50,true)||
   prefix("--non-interactive","--no-refresh","install","--name","--")&&exactPackages(n,a[5:])
 case "dnf","dnf5":
  if eq("-q","--setopt=timeout=15","--setopt=retries=1","--refresh","makecache")||eq("-q","repolist","--all")||eq("-q","repo","list","--all"){return true}
  check:="check-update";if n=="dnf5"{check="check-upgrade"}
  if eq("-q","--setopt=timeout=15","--setopt=retries=1","--refresh",check)||eq("-q","--setopt=timeout=15","--setopt=retries=1",check,"--security"){return true}
  if prefix("-q","repoquery","--available","--latest-limit=1","--queryformat","%{name}.%{arch}\t%{evr}\n"){return len(a)>6&&packageArgs(a[6:],200,false)}
  if prefix("-q","repoquery","--installed","--queryformat",fromRepoFormat){return len(a)>5&&packageArgs(a[5:],50,true)}
  filters:=0
  for len(a)>0&&strings.HasPrefix(a[0],"--exclude="){if !safePatchPackage(strings.TrimPrefix(a[0],"--exclude=")){return false};a=a[1:];filters++}
  return filters<=2500&&prefix("-y","--refresh","upgrade")&&(packageArgs(a[3:],50,true)||exactPackages(n,a[3:]))
 }
 return false
}
func trustedCommand(name string)(string,error){
 // Resolve only distro paths, not PATH, and reject user-writable targets or parents.
 paths:=[]string{name}
 if !filepath.IsAbs(name){paths=nil;for _,base:=range []string{"/usr/sbin","/usr/bin","/sbin","/bin"}{paths=append(paths,filepath.Join(base,name))}}
 for _,p:=range paths{
  resolved,e:=filepath.EvalSymlinks(p);if e!=nil{continue}
  safe:=true
  for cur:=resolved;;cur=filepath.Dir(cur){
   f,e:=os.Stat(cur);if e!=nil||f.Mode().Perm()&0022!=0||f.Sys().(*syscall.Stat_t).Uid!=0||(cur==resolved&&(!f.Mode().IsRegular()||f.Mode().Perm()&0111==0)){safe=false;break}
   if cur==filepath.Dir(cur){break}
  }
  if safe{return resolved,nil}
 }
 return "",errors.New("approved executable unavailable or unsafe")
}
func runCommandEnv(args []string, timeout time.Duration, extra map[string]string) (string,error) {
 if !authorizedCommand(args){return "",errors.New("command rejected by the local agent allowlist")}
 executable,err:=trustedCommand(args[0]);if err!=nil{return "",err}
 for key,value:=range extra{if key!="ZYPP_CONF"||args[0]!="zypper"||!regexp.MustCompile(`^/tmp/patchplan-zypper-locks-[0-9]+/zypp\.conf$`).MatchString(value){return "",errors.New("command environment rejected")}}
	ctx,cancel:=context.WithTimeout(context.Background(),timeout); defer cancel()
	cmd:=exec.CommandContext(ctx,executable,args[1:]...); cmd.Args[0]=args[0]; cmd.Stdin=nil; cmd.Dir="/"
	environment:=map[string]string{}
	for _,entry:=range agentChildEnvironment() { key,value,ok:=strings.Cut(entry,"="); if ok { environment[key]=value } }
 if os.Geteuid()!=0{for _,key:=range []string{"HOME","TMPDIR","XDG_CACHE_HOME"}{if value:=os.Getenv(key);value!=""{environment[key]=value}}}else{environment["HOME"]="/root"}
	environment["LC_ALL"]="C"; environment["DEBIAN_FRONTEND"]="noninteractive"
	for key,value:=range extra { environment[key]=value }
	keys:=make([]string,0,len(environment)); for key:=range environment { keys=append(keys,key) }; sort.Strings(keys)
	cmd.Env=make([]string,0,len(keys)); for _,key:=range keys { cmd.Env=append(cmd.Env,key+"="+environment[key]) }
	output:=boundedCommandOutput{limit:commandOutputLimit}
	cmd.Stdout=&output; cmd.Stderr=&output
	runErr:=cmd.Run(); text:=strings.TrimRight(output.String(),"\r\n")
	if ctx.Err()!=nil { return text,fmt.Errorf("%s timed out: %w",filepath.Base(args[0]),ctx.Err()) }
	if output.overflow { return text,fmt.Errorf("%s output exceeded the 32 MiB safety limit",filepath.Base(args[0])) }
	if runErr!=nil { return text,fmt.Errorf("%s failed: %w",filepath.Base(args[0]),runErr) }; return text,nil
}

const commandOutputLimit = 32 * 1024 * 1024

type boundedCommandOutput struct {
	bytes.Buffer
	overflow bool
	limit int
}

func (b *boundedCommandOutput) Write(value []byte) (int, error) {
	if b.limit <= 0 { b.limit=commandOutputLimit }
	if remaining := b.limit - b.Len(); remaining > 0 {
		if len(value) > remaining {
			_, _ = b.Buffer.Write(value[:remaining])
			b.overflow = true
		} else {
			_, _ = b.Buffer.Write(value)
		}
	} else if len(value) > 0 {
		b.overflow = true
	}
	// Always drain child output so the process cannot block on a full pipe.
	return len(value), nil
}

// Keep package inventory complete. Only trim output intended for the job log.
func packageLog(value string) string {
	value = strings.TrimSpace(value)
	const limit = 5000
	if len(value) <= limit {
		return strings.ToValidUTF8(value, "")
	}
	return "[Earlier output omitted]\n"+strings.ToValidUTF8(value[len(value)-limit:], "")
}

func safeError(err error) string { s:=strings.ReplaceAll(err.Error(),"\n"," "); if len(s)>1000 { s=s[:1000] }; return s }

func limitReportText(value string, limit int) string {
	if len(value)<=limit { return value }
	suffix:="\n... (truncated)"
	if limit<=len(suffix) { return strings.ToValidUTF8(value[:limit],"") }
	return strings.ToValidUTF8(value[:limit-len(suffix)],"")+suffix
}

func zypperSetting(config,key string) string {
	section:=""
	for _,line:=range strings.Split(config,"\n") {
		t:=strings.TrimSpace(line)
		if strings.HasPrefix(t,"[")&&strings.HasSuffix(t,"]") { section=strings.ToLower(strings.Trim(t,"[]")); continue }
		if section!="main"||strings.HasPrefix(t,"#")||strings.HasPrefix(t,";") { continue }
		name,value,ok:=strings.Cut(t,"=")
		if ok&&strings.EqualFold(strings.TrimSpace(name),key) { return strings.Trim(strings.TrimSpace(value),"\"'") }
	}
	return ""
}

func replaceZypperSetting(config,key,value string) string {
	lines:=strings.Split(config,"\n"); section:=""; found:=false; mainStart:=-1; mainEnd:=len(lines)
	for i,line:=range lines {
		t:=strings.TrimSpace(line)
		if strings.HasPrefix(t,"[")&&strings.HasSuffix(t,"]") {
			section=strings.ToLower(strings.Trim(t,"[]"))
			if section=="main"&&mainStart<0 { mainStart=i } else if mainStart>=0&&mainEnd==len(lines) { mainEnd=i }
			continue
		}
		if section!="main"||strings.HasPrefix(t,"#")||strings.HasPrefix(t,";") { continue }
		name,_,ok:=strings.Cut(t,"=")
		if ok&&strings.EqualFold(strings.TrimSpace(name),key) { lines[i]=key+" = "+value; found=true }
	}
	if found { return strings.Join(lines,"\n") }
	if mainStart>=0 { lines=append(lines[:mainEnd],append([]string{key+" = "+value},lines[mainEnd:]...)...); return strings.Join(lines,"\n") }
	return strings.TrimRight(config,"\n")+"\n\n[main]\n"+key+" = "+value+"\n"
}

// offersExactly reports whether each package that the job names with a version is offered in that version only.
func offersExactly(offers []update,versions map[string]string) bool {
	for name,version:=range versions {
		found:=false
		for _,u:=range offers { if u.ID==name||u.ID==""&&u.Name==name { if u.Candidate!=version { return false }; found=true } }
		if !found { return false }
	}
	return true
}

// The grammar of a package with one exact version, as each package manager takes it. Nothing here can be an option,
// a pattern, a path or the name of another package.
var (
	debExact=regexp.MustCompile(`^([a-z0-9][a-z0-9.+-]*(?::[a-z0-9]+)?)=((?:[0-9]{1,9}:)?[0-9A-Za-z](?:[0-9A-Za-z.+~-]*[0-9A-Za-z])?)$`)
	rpmExact=regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._+-]*)-([0-9]{1,9}:[0-9A-Za-z][0-9A-Za-z._+~^]*-[0-9A-Za-z][0-9A-Za-z._+~^]*)\.([a-z0-9_]{2,16})$`)
	zyppExact=regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._:+@-]{0,199}):([A-Za-z0-9][A-Za-z0-9._+-]*)\.([a-z0-9_]{2,16})=([0-9]{1,9}:[0-9A-Za-z][0-9A-Za-z._+~^]*-[0-9A-Za-z][0-9A-Za-z._+~^]*)$`)
	aptArch=regexp.MustCompile(` \(([a-z0-9]+)\)$`)
	epoch=regexp.MustCompile(`^[0-9]+:`)
)

// exactArg: s names one version of one package for this package manager.
func exactArg(manager,s string) bool {
	if len(s)>480 { return false }
	switch manager {
	case "apt-get": m:=debExact.FindStringSubmatch(s); return m!=nil&&safePatchPackage(m[1])
	case "dnf","dnf5": m:=rpmExact.FindStringSubmatch(s); return m!=nil&&safePatchPackage(m[1])
	case "zypper": m:=zyppExact.FindStringSubmatch(s); return m!=nil&&safePatchPackage(m[2])
	}
	return false
}

// aptFresh turns off the caches that APT keeps on disk. It takes one of them for current as long as the size and the
// second of the last change of an index or of dpkg's status are the same. A change in the second of the scan would
// stay unseen: APT would then look for the ordered version at a place in the index where another one stands now.
var aptFresh=[]string{"-o","Dir::Cache::pkgcache=","-o","Dir::Cache::srcpkgcache="}

// bindsVersions: this package manager can be told to install one version or nothing, checked with the real programs.
//   apt-get  name[:arch]=version           another version is an error, also when the index has changed
//   dnf(5)   name-epoch:version-release.arch   the same, although DNF reads the repositories again
//   zypper   repository:name.arch=edition  with "install --name". "update" would take any package that provides the
//            name, and without the repository the same version of another vendor
// "apk upgrade" takes names only, and "apk add name=version" would write a permanent pin to the host's own list of
// wanted packages. A job for certain versions is therefore refused there before anything starts.
func bindsVersions(manager string) bool { return manager=="apt-get"||manager=="dnf"||manager=="dnf5"||manager=="zypper" }

// exactArgs writes the packages of a job with their versions for the package manager. Everything comes from the
// offers that this host has just found itself; the job only said which of them it is for. nil: not possible.
func exactArgs(manager string,offers []update,installed map[string]string,names []string,versions map[string]string) []string {
	args:=[]string{}
	for _,name:=range names {
		found:=false
		for _,u:=range offers {
			if u.ID!=name&&u.Name!=name { continue }
			if u.Candidate==""||u.Candidate!=versions[name] { return nil }
			arg,edition:="",u.Candidate
			if manager!="apt-get"&&!epoch.MatchString(edition) { edition="0:"+edition } // otherwise any epoch would do
			switch manager {
			case "apt-get":
				arg=u.ID
				m:=aptArch.FindStringSubmatch(u.Name); if m==nil||strings.Contains(arg,":") { return nil }
				if m[1]!="all" { arg+=":"+m[1] }
				arg+="="+edition
			case "dnf","dnf5","zypper":
				i:=strings.LastIndex(u.Name,"."); if i<=0||installed[u.Name]=="" { return nil }
				if manager=="zypper" { arg=u.Source+":"+u.Name+"="+edition } else { arg=u.Name[:i]+"-"+edition+u.Name[i:] }
			}
			if !exactArg(manager,arg) { return nil }
			if !slices.Contains(args,arg) { args=append(args,arg) }
			found=true
		}
		if !found { return nil }
	}
	return args
}

func applyUpdates(offered job) result {
	names,excluded:=offered.Packages,offered.Excluded
	unclear:=func(why string) result { return result{State:"action",Code:"CANDIDATE_UNCLEAR",Message:why+" Nothing was started."} }
	if names==nil || len(names)>50 || len(excluded)>2500 { return result{State:"failed",Message:"The server sent too many package names."} }
	for _,n:=range append(append([]string{},names...),excluded...) { if !safePatchPackage(n) { return result{State:"failed",Message:"The server sent an invalid or ambiguous package name."} } }
	bound,latest,versions:=len(offered.Versions)>0,offered.Intent=="latest",offered.Versions
	var outcomes []outcome
	if bound {
		if !bindsVersions(managerName()) { return unclear("The package manager of this host cannot be told to install only one version of a package.") }
		for _,n:=range names { if offered.Versions[n]=="" { return unclear("The job does not say which version of every package it is for.") }; if slices.Contains(excluded,n) { return unclear("The job excludes a package that it is for.") } }
	}
	var offers []update
	if latest {
		snap,scanErr:=collectInventoryAsScanUser()
		if scanErr!=nil||snap.UpdateState!="ok"||snap.Truncated { return orBusy(offered,result{State:"action",Code:"PACKAGE_STATUS_UNKNOWN",Message:"This host could not complete an inventory, so nothing was started."}) }
		// From here on it is the exact job for what this host has just found itself.
		var refused *result
		if versions,outcomes,refused=chooseLatest(managerName(),snap,offered); refused!=nil { return *refused }
		names=slices.DeleteFunc(slices.Clone(names),func(n string) bool { return versions[n]=="" })
		offers,bound=snap.Updates,bindsVersions(managerName())
	} else if len(names)>0{
  snap,scanErr:=collectInventoryAsScanUser()
  if scanErr!=nil||snap.UpdateState!="ok"{return orBusy(offered,result{State:"action",Message:"Local update inventory unavailable."})}
  for _,n:=range names{
   found:=false
   for _,u:=range snap.Updates{if (u.ID==n||u.Name==n)&&u.Candidate!=""&&u.Candidate!=u.Current{found=true;break}}
   if !found{return result{State:"action",Message:"No matching local update offer."}}
  }
  if !sameSources(snap.Updates,offered.Sources){return result{State:"action",Code:"SOURCE_CHANGED",Message:"The offered version no longer comes from the approved source. Nothing was started."}}
  if !offersExactly(snap.Updates,offered.Versions){return result{State:"action",Code:"CANDIDATE_CHANGED",Message:"This host no longer offers the versions that the job is for. Nothing was started."}}
  offers=snap.Updates
 }
 manager:=detectManager(); if manager=="" { return result{State:"failed",Message:"This Linux distribution or package manager is unsupported."} }
	installed,err:=installedVersions(manager); if err!=nil || len(installed)==0 { return result{State:"failed",Message:"Could not read the installed package database."} }
	known:=map[string]bool{}; for n:=range installed { known[n]=true; if manager=="apt-get"{known[strings.Split(n,":")[0]]=true}; if manager=="dnf"||manager=="dnf5"||manager=="zypper"{if i:=strings.LastIndex(n,".");i>0{known[n[:i]]=true}} }
	var missing []string; for _,n:=range names { if !known[n] { missing=append(missing,n) } }; if len(missing)>0 { return result{State:"action",Message:"Packages are not installed or could not be identified: "+strings.Join(missing,", ")} }
	// The scan above has just refreshed the indexes and compared their versions with the job. Another refresh
	// could bring other versions, so these same indexes are installed from.
	refresh:=manager; if bound||latest { refresh="" }
	// With versions, the package manager gets them too. Other programs refresh indexes as well, so a comparison
	// alone does not keep a later version out.
	if bound { if names=exactArgs(manager,offers,installed,names,versions); names==nil { return unclear("A package of the job cannot be named with its exact version.") } }
	world:=""
	if latest&&!bound { if refused:=planLatest(offered,names,versions,installed,excluded,outcomes); refused!=nil { return *refused }; world=worldFile() }
	switch refresh {
	case "apt-get":
		if refreshOutput, refreshErr := runCommand([]string{"apt-get","-o","APT::Update::Error-Mode=any","-o","Acquire::Retries=1","-o","Acquire::http::Timeout=15","-o","Acquire::https::Timeout=15","update"},90*time.Second); refreshErr!=nil { return orBusy(offered,result{State:"failed",Message:"APT could not refresh package indexes: "+safeError(refreshErr),PackageOutput:packageLog(refreshOutput)}) }
	case "apk":
		if refreshOutput, refreshErr := runCommand([]string{"apk","update"},90*time.Second); refreshErr!=nil { return orBusy(offered,result{State:"failed",Message:"APK could not refresh package indexes: "+safeError(refreshErr),PackageOutput:packageLog(refreshOutput)}) }
	case "zypper":
		if refreshOutput, refreshErr := runCommand([]string{"zypper","--non-interactive","refresh"},90*time.Second); refreshErr!=nil { return orBusy(offered,result{State:"failed",Message:"Zypper could not refresh repositories: "+safeError(refreshErr),PackageOutput:packageLog(refreshOutput)}) }
	}
	args:=[]string{}
	env:=map[string]string{}
	var temporary string
	defer func(){ if temporary!="" { _=os.RemoveAll(temporary) } }()
	switch manager {
	case "apt-get":
		args=[]string{"apt-get","-y","-o","Dpkg::Options::=--force-confold","--no-remove"}
		if len(names)==0 { args=append(args,"upgrade") } else { if bound { args=append(args,aptFresh...) }; args=append(args,"--only-upgrade","install","--"); args=append(args,names...) }
	case "apk":
		args=[]string{"apk","upgrade"}; if len(names)>0 { args=append(args,"--"); args=append(args,names...) }
	case "dnf","dnf5": args=[]string{manager,"-y","--refresh","upgrade"}; if len(names)>0 { args=append(args,names...) }
	case "zypper":
		args=[]string{"zypper","--non-interactive","--no-refresh","update"}; if bound { args=append(args[:3],"install","--name","--") }
		args=append(args,names...)
	}
	if len(excluded)>0 {
		switch manager {
		case "apt-get":
			f,e:=os.CreateTemp("/tmp","patchplan-apt-pins-"); if e!=nil { return result{State:"failed",Message:"Could not create temporary APT preferences."} }; temporary=f.Name(); _=f.Chmod(0600)
			for _,pkg:=range excluded { if _,e=fmt.Fprintf(f,"\nPackage: %s\nPin: version *\nPin-Priority: -1\n",pkg); e!=nil { _=f.Close(); return result{State:"failed",Message:"Could not write temporary APT preferences."} } }
			if original,e2:=os.ReadFile("/etc/apt/preferences"); e2==nil { _,e=f.Write(append([]byte("\n"),original...)); if e!=nil { _=f.Close(); return result{State:"failed",Message:"Could not preserve existing APT preferences."} } } else if !errors.Is(e2,os.ErrNotExist) { _=f.Close(); return result{State:"failed",Message:"Could not read existing APT preferences."} }
			if e=f.Close(); e!=nil { return result{State:"failed",Message:"Could not close temporary APT preferences."} }; args=append([]string{args[0],"-o","Dir::Etc::preferences="+temporary},args[1:]...)
		case "apk":
			if latest { break } // the plan has been checked: it touches no excluded package
			held:=map[string]bool{}; for _,pkg:=range excluded { held[pkg]=true }; if len(names)>0 { selected:=map[string]bool{}; for _,pkg:=range names { selected[pkg]=true }; for pkg:=range installed { if !selected[pkg] { held[pkg]=true } } }
			packages:=make([]string,0,len(held)); for pkg:=range held { packages=append(packages,pkg) }; sort.Strings(packages); args=[]string{"apk","upgrade","--no-self-upgrade","--ignore","--"}; args=append(args,packages...)
		case "dnf","dnf5":
			filters:=make([]string,0,len(excluded)); for _,pkg:=range excluded { filters=append(filters,"--exclude="+pkg) }; args=append(args[:1],append(filters,args[1:]...)...)
		case "zypper":
			var e error; temporary,e=os.MkdirTemp("/tmp","patchplan-zypper-locks-"); if e!=nil { return result{State:"failed",Message:"Could not create isolated Zypper lock state."} }
			configText:=""; configBytes,e:=os.ReadFile("/etc/zypp/zypp.conf"); if e!=nil&&!errors.Is(e,os.ErrNotExist) { return result{State:"action",Message:"Could not read the system Zypper configuration."} }; configText=string(configBytes)
			locks:=filepath.Join(temporary,"locks"); originalPath:=zypperSetting(configText,"locksfile.path"); if originalPath=="" { originalPath="/etc/zypp/locks" }; if !filepath.IsAbs(originalPath)||strings.Contains(originalPath,"{") { return result{State:"action",Message:"The Zypper locks path cannot be resolved safely; exceptions were not applied."} }
			existingLocks,e:=os.ReadFile(originalPath); if e!=nil&&!errors.Is(e,os.ErrNotExist) { return result{State:"action",Message:"Could not read the configured Zypper locks file."} }; var lockText strings.Builder; lockText.Write(existingLocks)
			for _,pkg:=range excluded { name:=pkg; if _,ok:=installed[pkg]; ok&&strings.LastIndex(pkg,".")>0 { name=pkg[:strings.LastIndex(pkg,".")] }; fmt.Fprintf(&lockText,"\n\ntype: package\nsolvable_name: %s\nmatch_type: exact\ncase_sensitive: on\n",name) }
			if e=os.WriteFile(locks,[]byte(lockText.String()),0600); e!=nil { return result{State:"failed",Message:"Could not write isolated Zypper locks."} }
			configText=replaceZypperSetting(configText,"locksfile.path",locks); configText=replaceZypperSetting(configText,"locksfile.apply","true")
			configPath:=filepath.Join(temporary,"zypp.conf"); if e=os.WriteFile(configPath,[]byte(configText),0600); e!=nil { return result{State:"failed",Message:"Could not write isolated Zypper configuration."} }; env["ZYPP_CONF"]=configPath
		}
	}
	// No deadline kill once the transaction starts (H-10, N-03). Status rules: a failure before
	// the package manager started is "failed"; a non-zero exit is "failed" only when installed
	// versions are unchanged, the exit was not a signal, no package operation is still active and
	// the read-only database check passes; anything else after start is "unknown".
	commandOutput,exit,started,runErr,refused:=startTransaction(offered,args,env)
	if refused!=nil { return *refused }
	packageOutput:=packageLog(commandOutput)
	fmt.Fprintln(os.Stderr,"Patchplan package manager output:\n"+packageOutput)
	if !started { return result{State:"failed",Code:"PACKAGE_MANAGER_FAILED",Message:"The package manager could not be started: "+safeError(runErr)} }
	zypperReboot:=false
	if exit!=nil && manager=="zypper" && exit.ExitCode()==102 { exit=nil; zypperReboot=true }
	if exit!=nil || runErr!=nil {
		after,readErr:=installedVersions(manager)
		changed:=readErr!=nil || !sameVersions(installed,after)
		signalled:=exit!=nil && exit.ProcessState!=nil && exit.ProcessState.Sys().(syscall.WaitStatus).Signaled()
		busy,_:=pmBusy()
		if failureState(runErr!=nil,changed,signalled,busy,packageStateConsistent(manager))=="failed" {
			return result{State:"failed",Code:"PACKAGE_MANAGER_FAILED",Message:fmt.Sprintf("The package manager exited with status %d without changing installed packages.",exit.ExitCode()),PackageOutput:packageOutput}
		}
		return result{State:"unknown",Code:"OUTCOME_UNKNOWN",Message:"The package operation ended abnormally after it may have changed the system. Verify package status on the host.",PackageOutput:packageOutput,Reboot:rebootRequired(manager)}
	}
	updated,err:=installedVersions(manager); if err!=nil { return result{State:"unknown",Code:"OUTCOME_UNKNOWN",Message:"Updates ran, but installed package versions could not be re-read.",PackageOutput:packageOutput,Reboot:rebootRequired(manager)} }
	changes:=[]string{}
	list:=listChanges(installed,updated)
	requested:=map[string]bool{}
	for _,name:=range offered.Packages { requested[name]=true }
	otherChanges:=0
	for name,newVersion:=range updated {
		oldVersion:=installed[name]
		if oldVersion==newVersion { continue }
		base:=packageBase(manager,name)
		if len(requested)>0 && (oldVersion=="" || !requested[name] && !requested[base]) {
			otherChanges++
			continue
		}
		changes=append(changes,fmt.Sprintf("%s %s → %s",name,oldVersion,newVersion))
	}
	sort.Strings(changes)
	reboot:=rebootRequired(manager)||zypperReboot
	if len(versions)>0 {
		var all,some bool
		if latest&&manager=="apk" { versions=apkTaken(offered,installed,updated,versions) }
		outcomes,all,some=afterwards(manager,installed,updated,versions,outcomes)
		ended:=result{State:"action",Code:"VERSION_NOT_CONFIRMED",Message:"The package manager ended without an error, but the ordered versions are not installed.",Installed:limitReportText(strings.Join(changes,"\n"),15000),PackageOutput:packageOutput,Reboot:reboot,Changes:list,Outcomes:outcomes}
		if some { ended.Code,ended.Message="PARTIAL_RESULT","The package manager updated only a part of the selected packages." }
		if !all { return ended }
		if world!=""&&world!=worldFile() { ended.Code,ended.Message="LOCAL_POLICY_CHANGED","The packages are updated, but /etc/apk/world is not what it was."; return ended }
		if !fromSources(manager,offers,offered,versions) { ended.Code,ended.Message="SOURCE_NOT_CONFIRMED","The ordered version is installed, but not confirmed from the approved repository."; return ended }
	}
	if manager=="apk" { for n,v:=range updated { if strings.HasPrefix(n,"linux-")&&installed[n]!=v { reboot=true } } }
	if len(names)>0 && len(changes)==0 && otherChanges>0 {
		return result{State:"action",Message:fmt.Sprintf("No selected package changed version. %d other packages changed.",otherChanges),PackageOutput:packageOutput,Reboot:reboot,Changes:list,Outcomes:outcomes}
	}
	if len(changes)>0 {
		message:="Package versions changed after the update."
		if otherChanges>0 { message=fmt.Sprintf("Selected package versions changed. %d other packages also changed.",otherChanges) }
		return result{State:"installed",Message:message,Installed:limitReportText(strings.Join(changes,"\n"),15000),PackageOutput:packageOutput,Reboot:reboot,Changes:list,Outcomes:outcomes} }
	return result{State:"noop",Message:"No package versions changed.",PackageOutput:packageOutput,Reboot:reboot,Changes:list,Outcomes:outcomes}
}

// packageBase is the name of an installed package without its architecture.
func packageBase(manager,name string) string {
	base:=strings.SplitN(name,":",2)[0]
	if manager=="dnf" || manager=="dnf5" || manager=="zypper" {
		if i:=strings.LastIndex(base,"."); i>0 { base=base[:i] }
	}
	return base
}

// hasVersions: every package of the job is installed in the version that the job is for. An RPM system can hold
// several versions of one package (kernels), so there every installed one counts.
var hasVersions = func(manager string,installed,versions map[string]string) bool {
	pairs:=map[[2]string]bool{}
	add:=func(name,version string) { pairs[[2]string{name,version}]=true; pairs[[2]string{packageBase(manager,name),version}]=true }
	for name,version:=range installed { add(name,version) }
	if manager!="apt-get" && manager!="apk" {
		out,err:=runCommand([]string{"rpm","-qa","--qf","%{NAME}.%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n"},45*time.Second); if err!=nil { return false }
		for _,line:=range strings.Split(out,"\n") { if f:=strings.Split(line,"\t"); len(f)>=2 { add(f[0],strings.TrimPrefix(f[1],"0:")) } }
	}
	for name,version:=range versions { if !pairs[[2]string{name,version}] { return false } }
	return true
}

func sameVersions(a,b map[string]string) bool {
	if len(a)!=len(b) { return false }
	for k,v:=range a { if b[k]!=v { return false } }
	return true
}

func detectManager() string {
	b,err:=os.ReadFile("/etc/os-release"); if err!=nil { return "" }
	distro:=""; for _,line:=range strings.Split(string(b),"\n") { key,value,ok:=strings.Cut(line,"="); if ok&&key=="ID" { distro=strings.Trim(strings.Trim(value,"\""),"'"); break } }
	if distro=="alpine" { if _,err=exec.LookPath("apk"); err==nil { return "apk" }; return "" }
	if distro=="opensuse-leap" { if _,err=exec.LookPath("zypper"); err==nil { return "zypper" }; return "" }
	if distro=="opensuse-tumbleweed"||distro=="opensuse-microos"||distro=="opensuse-aeon"||distro=="opensuse-kalpa" { return "" }
	if _,err=exec.LookPath("apt-get"); err==nil { return "apt-get" }
	if _,err=exec.LookPath("dnf5"); err==nil { return "dnf5" }
	if _,err=exec.LookPath("dnf"); err==nil { return "dnf" }
	return ""
}

func installedVersions(manager string) (map[string]string,error) {
	return readInstalled(manager,nil)
}

// Preserve the package keys used by the installer. Only inventory requests
// metadata, and the details come from the same record as the version.
func readInstalled(manager string, details map[string]installedPackage) (map[string]string,error) {
	var args []string
	switch manager {
	case "apt-get":
		args=[]string{"dpkg-query","-W","-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${Architecture}\t${Maintainer}\n"}
	case "apk":
		b,err:=os.ReadFile("/lib/apk/db/installed")
		if err!=nil { return nil,err }
		return parseInstalled(manager,string(b),details),nil
	default:
		args=[]string{"rpm","-qa","--qf","%{NAME}.%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n"}
	}
	out,err:=runCommand(args,45*time.Second)
	if err!=nil { return nil,err }
	return parseInstalled(manager,out,details),nil
}

func parseInstalled(manager,out string,details map[string]installedPackage) map[string]string {
	versions:=map[string]string{}; held:=false
	add:=func(name,version,arch,owner string) {
		if name=="" || version=="" { return }
		versions[name]=version
		if details==nil { return }
		owner=strings.TrimSpace(strings.SplitN(owner,"<",2)[0])
		if owner=="(none)" || strings.Contains(owner,"@") || len(owner)>160 { owner="" }
		p:=installedPackage{Arch:arch,Held:held}
		if manager=="apt-get" || manager=="apk" { p.Maintainer=owner } else { p.Vendor=owner }
		details[name]=p
	}
	if manager=="apk" {
		for _,entry:=range strings.Split(out,"\n\n") {
			var name,version,arch,owner string
			for _,line:=range strings.Split(entry,"\n") {
				if len(line)<2 || line[1]!=':' { continue }
				switch line[0] {
				case 'P': name=line[2:]
				case 'V': version=line[2:]
				case 'A': arch=line[2:]
				case 'm': owner=line[2:]
				}
			}
			add(name,version,arch,owner)
		}
		return versions
	}
	for _,line:=range strings.Split(out,"\n") {
		fields:=strings.SplitN(line,"\t",5)
		if manager=="apt-get" {
			if len(fields)<3 || len(fields[0])<2 || fields[0][1]!='i' { continue }
			held=fields[0][0]=='h' // apt-mark hold
			fields=fields[1:]
		}
		if len(fields)<2 { continue }
		var arch,owner string
		if len(fields)>=4 { arch,owner=fields[2],fields[3] }
		version:=fields[1]
		if manager!="apt-get" { version=strings.TrimPrefix(version,"0:") }
		add(fields[0],version,arch,owner)
	}
	return versions
}

func rebootRequired(manager string) bool {
	for _,path:=range []string{"/run/reboot-required","/run/reboot-needed"} { if _,err:=os.Stat(path); err==nil { return true } }
	if manager=="dnf"||manager=="dnf5"||manager=="zypper" {
		if _,err:=trustedCommand("needs-restarting"); err==nil {
   _,err=runCommand([]string{"needs-restarting","-r"},15*time.Second)
   if err==nil {return false}
			var exit *exec.ExitError
			return errors.As(err,&exit)&&exit.ExitCode()==1
		}
	}
	return kernelReplacedSinceBoot("/boot",bootMillis())
}

// Minimal Debian, Ubuntu and Alpine installations have no hook that writes reboot-required. A kernel
// image that the package manager placed after the last boot is then the evidence: the running system
// cannot be using it. Inode change time is used because packages preserve the file's own date.
func kernelReplacedSinceBoot(dir string, boot int64) bool {
	entries,err:=os.ReadDir(dir); if err!=nil||boot==0 { return false }
	for _,e:=range entries {
		if !strings.HasPrefix(e.Name(),"vmlinuz")&&!strings.HasPrefix(e.Name(),"vmlinux")&&!strings.HasPrefix(e.Name(),"Image") { continue }
		info,err:=e.Info(); if err!=nil||!info.Mode().IsRegular() { continue }
		if st,ok:=info.Sys().(*syscall.Stat_t); ok&&int64(st.Ctim.Sec)*1000>boot { return true }
	}
	return false
}

func bootMillis() int64 {
	b,err:=os.ReadFile("/proc/stat"); if err!=nil { return 0 }
	for _,l:=range strings.Split(string(b),"\n") { if strings.HasPrefix(l,"btime ") { n,_:=strconv.ParseInt(strings.TrimPrefix(l,"btime "),10,64); return n*1000 } }
	return 0
}

func collectInventory() (inventory,error) {
	sys,err:=collectSystem(); if err!=nil { return inventory{},err }
	manager:=detectManager(); snap:=inventory{System:sys,Updates:[]update{},Repos:[]map[string]string{},UpdateState:"unsupported",RepoState:"unsupported",Notes:[]string{},PackageComparison:false}
	if manager=="" { snap.Notes=append(snap.Notes,"This Linux distribution or package manager is unsupported."); return snap,nil }
	snap.System.Manager=manager
	details:=map[string]installedPackage{}
	installed,installedErr:=readInstalled(manager,details); if installedErr!=nil { snap.Notes=append(snap.Notes,"Installed package inventory could not be read."); snap.UpdateState="error" }
	latest:=map[string]update{}
	packageLatest:=map[string]string{}
	current:=map[string]bool{}
	switch manager {
	case "apt-get":
		aptInventory(&snap,installed,latest,packageLatest,current,os.Getenv("PATCHPLAN_INDEX_FRESH")=="true")
	case "apk":
		out,e:=runCommand([]string{"apk","--no-network","version","-v"},60*time.Second)
		fresh:=os.Getenv("PATCHPLAN_INDEX_FRESH")=="true"
		for _,line:=range strings.Split(out,"\n") { f:=strings.Fields(line); if len(f)<3||f[1]!="<"&&f[1]!="=" { continue }; for name,current:=range installed { if f[0]==name+"-"+current { if fresh { packageLatest[name]=f[2] }; if fresh&&e==nil&&f[1]=="<" { latest[name]=update{ID:name,Name:name,Current:current,Candidate:f[2]} }; break } } }
		if fresh { apkPolicy(installed,latest,current) }
		snap.Repos=apkRepositories()
		if os.Getenv("PATCHPLAN_INDEX_FRESH")!="true" { snap.UpdateState="partial"; snap.Notes=append(snap.Notes,"APK could not refresh all repository indexes.") } else { snap.UpdateState="ok" }; if e!=nil { snap.UpdateState="error"; snap.Notes=append(snap.Notes,"APK could not check package versions.") }
		if len(snap.Repos)==0 { snap.RepoState="partial"; snap.Notes=append(snap.Notes,"APK repository configuration could not be read.") } else { snap.RepoState="ok" }
	case "dnf","dnf5":
		dnfInventory(&snap,installed,latest,packageLatest,manager,os.Getenv("PATCHPLAN_INDEX_FRESH")=="true")
		for name,version:=range installed { if _,offered:=latest[name]; !offered&&snap.UpdateState=="ok"&&packageLatest[name]==version { current[name]=true } }
	case "zypper":
		fresh:=os.Getenv("PATCHPLAN_INDEX_FRESH")=="true"
		out,e:=runCommand([]string{"zypper","--non-interactive","--no-refresh","--xmlout","list-updates"},90*time.Second); snap.UpdateState="ok"; snap.RepoState="partial"
		validExit:=e==nil; if e!=nil { var ee *exec.ExitError; validExit=errors.As(e,&ee)&&(ee.ExitCode()==100||ee.ExitCode()==101) }
		if validExit { if offers,ok:=zypperOffers(out); !ok { snap.UpdateState="partial" } else if fresh { for _,u:=range offers { id:=u.Name+"."+u.Arch; latest[id]=update{ID:u.Name,Name:id,Current:u.Old,Candidate:u.Edition,Source:u.Source.Alias}; packageLatest[id]=u.Edition } } else { snap.UpdateState="partial"; snap.Notes=append(snap.Notes,"Zypper could not verify current repository metadata.") } } else { snap.UpdateState="error"; snap.Notes=append(snap.Notes,"Zypper could not check for updates.") }
		if repos,addresses,reposErr:=zypperRepositories(); reposErr==nil&&len(repos)>0 { snap.Repos=repos; for id,u:=range latest { u.Origin=originOf([]string{u.Source},addresses); latest[id]=u }; if snap.UpdateState=="ok" { zypperCurrent(installed,latest,current,details) }; snap.RepoState="ok" } else { snap.RepoState="error"; snap.Notes=append(snap.Notes,"Zypper repositories could not be read.") }
	}
	if installedErr!=nil { snap.UpdateState="error"; snap.PackageComparison=false }
	for _,u:=range latest { snap.Updates=append(snap.Updates,u) }; sort.Slice(snap.Updates,func(i,j int)bool{return snap.Updates[i].ID<snap.Updates[j].ID}); snap.Total=len(snap.Updates); if snap.Total>500 { snap.Updates=snap.Updates[:500]; snap.Truncated=true; if snap.UpdateState!="error" { snap.UpdateState="partial" } }
	rows:=make([]installedPackage,0,min(len(installed),2500)); keys:=make([]string,0,len(installed)); for name:=range installed { keys=append(keys,name) }; sort.Strings(keys)
	for _,name:=range keys { if len(rows)>=2500 { break }; p:=details[name]; p.Name=name; p.Installed=installed[name]; p.Current=current[name]&&installedErr==nil; p.Comparison="unknown"; candidate:=packageLatest[name]; if candidate=="" { if u,ok:=latest[name]; ok { candidate=u.Candidate } }; if candidate!="" { p.Latest=candidate; if candidate==p.Installed { p.Comparison="current" } else { p.Comparison="different" } }; rows=append(rows,p) }
	state:="ok"; if installedErr!=nil { state="error" } else if len(installed)>len(rows) { state="partial" }
	snap.InstalledPackages=map[string]any{"state":state,"total":len(installed),"rows":rows}; snap.PackageComparison=installedErr==nil
	if len(snap.Notes)>12 { snap.Notes=snap.Notes[:12] }
	return snap,nil
}

type zypperOffer struct { Name string `xml:"name,attr"`; Edition string `xml:"edition,attr"`; Arch string `xml:"arch,attr"`; Old string `xml:"edition-old,attr"`; Source struct { Alias string `xml:"alias,attr"` } `xml:"source"` }

// zypperOffers reads "zypper --xmlout list-updates": <stream><update-status><update-list><update .../>. Without the
// list the answer is not usable. That is no host without updates.
func zypperOffers(out string) ([]zypperOffer,bool) {
	var doc struct { Status []struct { List []struct { Updates []zypperOffer `xml:"update"` } `xml:"update-list"` } `xml:"update-status"` }
	if xml.Unmarshal([]byte(out),&doc)!=nil || len(doc.Status)!=1 || len(doc.Status[0].List)!=1 { return nil,false }
	return doc.Status[0].List[0].Updates,true
}

func dnfInventory(snap *inventory,installed map[string]string,updates map[string]update,packageLatest map[string]string,manager string,fresh bool) {
	check:="check-update"; if manager=="dnf5" { check="check-upgrade" }
	base:=[]string{manager,"-q","--setopt=timeout=15","--setopt=retries=1"}
	// The account of the scan has a cache of its own. DNF 4 keeps it in /var/tmp and trusts it for two days, whatever
	// was refreshed for root a moment ago.
	out,updateErr:=runCommand(append(append([]string{},base...),"--refresh",check),90*time.Second)
	security:=map[string]bool{}
	securityOut,securityErr:=runCommand(append(append([]string{},base...),check,"--security"),90*time.Second)
	parseUpdates:=func(output string,markSecurity bool) int {
		count:=0
		for _,line:=range strings.Split(output,"\n") {
			fields:=strings.Fields(line); var id,candidate,source string
			if len(fields)==4&&packageRE.MatchString(fields[0]) { id=fields[0]+"."+fields[1]; candidate=fields[2]; source=fields[3]
			} else if len(fields)==3&&strings.Contains(fields[0],".") { id,candidate,source=fields[0],fields[1],fields[2] } else { continue }
			if markSecurity { security[id]=true; continue }
			// DNF 4 lists a version once for every repository that has it, and takes any of them.
			if known,ok:=updates[id]; ok&&known.Candidate==candidate&&!slices.Contains(strings.Split(known.Source,", "),source) { list:=append(strings.Split(known.Source,", "),source); sort.Strings(list); source=strings.Join(list,", ") }
			updates[id]=update{ID:id,Name:id,Current:installed[id],Candidate:candidate,Source:source}; count++
		}
		return count
	}
	parsed:=parseUpdates(out,false)
	validCheck:=updateErr==nil
	if updateErr!=nil { var exit *exec.ExitError; validCheck=errors.As(updateErr,&exit)&&exit.ExitCode()==100 }
	if validCheck {
		if securityErr==nil||exitCode(securityErr)==100 { parseUpdates(securityOut,true) } else { snap.Notes=append(snap.Notes,"DNF could not identify security updates.") }
		addresses:=dnfAddresses(dnfRepositoryFolders)
		for id,item:=range updates { item.Security=security[id]; item.Origin=originOf(strings.Split(item.Source,", "),addresses); updates[id]=item }
		if !fresh { snap.UpdateState="partial"; snap.Notes=append(snap.Notes,"DNF could not refresh all repository metadata.")
		} else if updateErr!=nil&&parsed==0 { snap.UpdateState="partial"; snap.Notes=append(snap.Notes,"DNF found updates that could not be parsed.")
		} else { snap.UpdateState="ok" }
	} else { snap.UpdateState="error"; snap.Notes=append(snap.Notes,"DNF could not check for available updates.") }
	repoCommand:=[]string{manager,"-q","repolist","--all"}; if manager=="dnf5" { repoCommand=[]string{manager,"-q","repo","list","--all"} }
	repoOut,repoErr:=runCommand(repoCommand,45*time.Second)
	for _,line:=range strings.Split(repoOut,"\n") {
		m:=dnfRepoRE.FindStringSubmatch(line); if len(m)!=4 { continue }
		status:="Disabled"; if m[3]=="enabled" { status="Enabled" }
		snap.Repos=append(snap.Repos,map[string]string{"kind":"DNF","name":strings.TrimSpace(m[2]),"suite":m[1],"status":status})
	}
	if repoErr!=nil { snap.RepoState="error"; snap.Notes=append(snap.Notes,"DNF could not list package sources.")
	} else if len(snap.Repos)==0 { snap.RepoState="partial"; snap.Notes=append(snap.Notes,"DNF repository output could not be parsed.")
	} else { snap.RepoState="ok" }
	keys:=make([]string,0,len(installed)); for name:=range installed { keys=append(keys,name) }; sort.Strings(keys); if len(keys)>2500 { keys=keys[:2500] }
	for start:=0;start<len(keys);start+=200 {
		end:=min(start+200,len(keys)); args:=append([]string{manager,"-q","repoquery","--available","--latest-limit=1","--queryformat","%{name}.%{arch}\t%{evr}\n"},keys[start:end]...) // DNF 5 ends no line by itself
		versions,err:=runCommand(args,45*time.Second); if err!=nil { snap.Notes=append(snap.Notes,"DNF could not look up latest versions for all installed packages."); continue }
		for _,line:=range strings.Split(versions,"\n") { fields:=strings.SplitN(line,"\t",2); if len(fields)!=2||fields[0]==""||fields[1]=="" { continue }; value:=strings.TrimPrefix(fields[1],"0:"); if fresh&&packageLatest[fields[0]]=="" { packageLatest[fields[0]]=value } }
	}
}

func exitCode(err error) int { var exit *exec.ExitError; if errors.As(err,&exit) { return exit.ExitCode() }; return -1 }

func aptInventory(snap *inventory,installed map[string]string,updates map[string]update,packageLatest map[string]string,current map[string]bool,fresh bool) {
	out,updateErr:=runCommand([]string{"apt","list","--upgradable"},45*time.Second)
	unparsed:=false
	for _,line:=range strings.Split(out,"\n") {
		m:=aptRE.FindStringSubmatch(line)
		if len(m)!=6 { if strings.Contains(line,"[upgradable from:") { unparsed=true }; continue }
		item:=update{ID:m[1],Name:m[1]+" ("+m[4]+")",Current:m[5],Candidate:m[3],Source:m[2],Security:strings.Contains(m[2],"-security")||strings.HasSuffix(m[2],"/security")}
		updates[m[1]]=item
		for name:=range installed {
			base,arch,hasArch:=strings.Cut(name,":")
			if base==m[1]&&(!hasArch||arch==m[4]||m[4]=="all") { updates[name]=item }
		}
	}
	if updateErr!=nil { snap.UpdateState="error"; snap.Notes=append(snap.Notes,"APT could not list available updates.")
	} else if !fresh||unparsed { snap.UpdateState="partial"; if !fresh { snap.Notes=append(snap.Notes,"APT could not refresh all indexes; results may be stale.") }; if unparsed { snap.Notes=append(snap.Notes,"Some APT update rows could not be parsed.") }
	} else { snap.UpdateState="ok" }
	policy,reposErr:=runCommand([]string{"apt-cache","policy"},45*time.Second)
	repos:=[]map[string]string{}
	repoIndexes:=map[string]int{}
	repoTruncated:=false
	addRepo:=func(address,suite string) int {
		origin:=httpOrigin(address); key:=origin+"\x00"+suite
		if index,ok:=repoIndexes[key]; ok { return index }
		if len(repos)>=100 { repoTruncated=true; return -1 }
		index:=len(repos); repoIndexes[key]=index
		repos=append(repos,map[string]string{"kind":"APT","name":origin,"address":origin,"suite":suite,"status":"Active in index"})
		return index
	}
	for _,line:=range strings.Split(policy,"\n") { if m:=aptPolicyRepoRE.FindStringSubmatch(line); len(m)==3 { addRepo(m[1],m[2]) } }
	if reposErr!=nil { snap.RepoState="error"; snap.Notes=append(snap.Notes,"APT could not read package sources.")
	} else if !fresh||repoTruncated { snap.RepoState="partial"; if repoTruncated { snap.Notes=append(snap.Notes,"APT repository list was truncated.") }
	} else { snap.RepoState="ok" }
	keys:=make([]string,0,len(installed)); for name:=range installed { keys=append(keys,name) }; sort.Strings(keys)
	requested:=keys; if len(requested)>2500 { requested=requested[:2500] }
	type policyRow struct { Name,Installed,Candidate,Latest,LatestSource string; InstalledRepos,UpdateRepos []int }
	rowsByName:=map[string]*policyRow{}
	origins:=map[string]map[string][]string{}
	missed:=0
	for start:=0;start<len(requested);start+=200 {
		end:=min(start+200,len(requested)); args:=append([]string{"apt-cache","policy"},requested[start:end]...)
		output,e:=runCommand(args,45*time.Second); if e!=nil { missed+=end-start; continue }
		var current *policyRow; version:=""
		noteOrigins(output,origins)
		for _,line:=range strings.Split(output,"\n") {
			if m:=aptPolicyPackageRE.FindStringSubmatch(line); len(m)==3 {
				name:=m[1]; if name=="" { name=m[2] }; current=&policyRow{Name:name,InstalledRepos:[]int{},UpdateRepos:[]int{}}; rowsByName[name]=current; version=""; continue
			}
			if current==nil { continue }
			trimmed:=strings.TrimSpace(line)
			if strings.HasPrefix(trimmed,"Installed: ") { current.Installed=strings.TrimSpace(strings.TrimPrefix(trimmed,"Installed: ")); if current.Installed=="(none)" { current.Installed="" }; continue }
			if strings.HasPrefix(trimmed,"Candidate: ") { current.Candidate=strings.TrimSpace(strings.TrimPrefix(trimmed,"Candidate: ")); if current.Candidate=="(none)" { current.Candidate="" }; continue }
			if m:=aptPolicyVersionRE.FindStringSubmatch(line); len(m)==2 { version=m[1]; continue }
			if m:=aptPolicyRepoRE.FindStringSubmatch(line); len(m)==3&&version!="" {
				index:=addRepo(m[1],m[2]); if index>=0&&current.Installed==version&&!containsIndex(current.InstalledRepos,index) { current.InstalledRepos=append(current.InstalledRepos,index) }
				if index>=0&&current.Candidate==version&&!containsIndex(current.UpdateRepos,index) { current.UpdateRepos=append(current.UpdateRepos,index) }
				if current.Latest==""||debianVersionCompare(version,current.Latest)>0 { current.Latest=version; origin:=httpOrigin(m[1]); current.LatestSource=origin+" · "+m[2] }
			}
		}
	}
	rows:=make([]repoPackage,0,len(requested))
	for _,name:=range requested {
		row:=rowsByName[name]
		if row==nil {
			missed++
			rows=append(rows,repoPackage{Name:name,Installed:installed[name],Comparison:"unknown",InstalledRepos:[]int{},UpdateRepos:[]int{}})
			continue
		}
		if row.Installed=="" { row.Installed=installed[name] }
		if fresh&&row.Latest!="" { packageLatest[name]=row.Latest }
		comparison:="unknown"; if fresh&&row.Latest!=""&&row.Installed!="" { if debianVersionCompare(row.Installed,row.Latest)==0 { comparison="current" } else { comparison="different" } }
		candidate:=row.Candidate
		if offer,ok:=updates[name]; ok { candidate=offer.Candidate
			for key,same:=range updates { if same.Name==offer.Name&&same.Candidate==offer.Candidate { same.Origin=strings.Join(origins[name][offer.Candidate],","); updates[key]=same } }
		} else if fresh&&row.Candidate!=""&&row.Candidate==installed[name]&&len(origins[name][row.Candidate])>0 { current[name]=true }
		rows=append(rows,repoPackage{Name:name,Installed:row.Installed,Candidate:candidate,Latest:row.Latest,LatestSource:row.LatestSource,Comparison:comparison,InstalledRepos:row.InstalledRepos,UpdateRepos:row.UpdateRepos})
	}
	state:="ok"; if reposErr!=nil { state="error" } else if !fresh||missed>0||len(keys)>len(requested)||len(rows)>2500||repoTruncated { state="partial" }
	if repoTruncated&&snap.RepoState=="ok" { snap.RepoState="partial"; snap.Notes=append(snap.Notes,"APT repository list was truncated.") }
	snap.RepoPackages=map[string]any{"state":state,"total":len(keys),"rows":rows}
	snap.Repos=repos
}

func apkRepositories() []map[string]string {
	content,err:=os.ReadFile("/etc/apk/repositories"); if err!=nil { return []map[string]string{} }
	rows:=[]map[string]string{}; seen:=map[string]bool{}
	for _,line:=range strings.Split(string(content),"\n") {
		fields:=strings.Fields(strings.SplitN(line,"#",2)[0]); if len(fields)==0 { continue }
		address:=httpOrigin(fields[len(fields)-1]); if address==""||seen[address] { continue }; seen[address]=true
		name:=address; if strings.HasPrefix(fields[0],"@") { name=fields[0] }
		rows=append(rows,map[string]string{"kind":"APK","name":name,"address":address,"status":"Configured"})
		if len(rows)>=100 { break }
	}
	return rows
}

func zypperRepositories() ([]map[string]string,map[string][]string,error) {
	out,err:=runCommand([]string{"zypper","--non-interactive","--no-refresh","--xmlout","repos","--uri"},45*time.Second); if err!=nil { return nil,nil,err }
	var doc struct { Repos []struct { Alias string `xml:"alias,attr"`; Name string `xml:"name,attr"`; Enabled string `xml:"enabled,attr"`; URL string `xml:"url"` } `xml:"repo-list>repo"` }
	if err=xml.Unmarshal([]byte(out),&doc); err!=nil { return nil,nil,err }
	addresses:=map[string][]string{}; for _,repo:=range doc.Repos { addresses[repo.Alias]=append(addresses[repo.Alias],repo.URL) }
	rows:=make([]map[string]string,0,len(doc.Repos))
	for _,repo:=range doc.Repos { status:="Disabled"; if repo.Enabled=="1" { status="Enabled" }; rows=append(rows,map[string]string{"kind":"Zypper","name":repo.Alias,"suite":repo.Name,"address":httpOrigin(repo.URL),"status":status}); if len(rows)>=100 { break } }
	return rows,addresses,nil
}

func containsIndex(values []int,wanted int) bool { for _,value:=range values { if value==wanted { return true } }; return false }

func httpOrigin(address string) string {
	u,err:=url.Parse(strings.TrimSpace(address)); if err!=nil||u.Hostname()==""||(u.Scheme!="http"&&u.Scheme!="https"&&u.Scheme!="ftp") { return "" }
	return u.Scheme+"://"+u.Host
}

func debianVersionCompare(left,right string) int {
	leftEpoch,leftVersion:=debianEpoch(left); rightEpoch,rightVersion:=debianEpoch(right)
	if comparison:=compareNumericStrings(leftEpoch,rightEpoch); comparison!=0 { return comparison }
	leftUpstream,leftRevision:=debianRevision(leftVersion); rightUpstream,rightRevision:=debianRevision(rightVersion)
	if comparison:=debianRevisionCompare(leftUpstream,rightUpstream); comparison!=0 { return comparison }
	return debianRevisionCompare(leftRevision,rightRevision)
}

func debianEpoch(value string) (string,string) { if epoch,rest,ok:=strings.Cut(value,":"); ok&&epoch!="" { if _,err:=strconv.ParseUint(epoch,10,64); err==nil { return epoch,rest } }; return "0",value }
func debianRevision(value string) (string,string) { if index:=strings.LastIndex(value,"-"); index>=0 { return value[:index],value[index+1:] }; return value,"0" }
func compareNumericStrings(left,right string) int { left=strings.TrimLeft(left,"0"); right=strings.TrimLeft(right,"0"); if len(left)<len(right) { return -1 }; if len(left)>len(right) { return 1 }; if left<right { return -1 }; if left>right { return 1 }; return 0 }
func debianOrder(value byte) int { if value=='~' { return -1 }; if value==0 { return 0 }; if value>='0'&&value<='9' { return 0 }; if (value>='A'&&value<='Z')||(value>='a'&&value<='z') { return int(value) }; return int(value)+256 }
func debianRevisionCompare(left,right string) int {
	i,j:=0,0
	for i<len(left)||j<len(right) {
		for (i<len(left)&&!(left[i]>='0'&&left[i]<='9'))||(j<len(right)&&!(right[j]>='0'&&right[j]<='9')) {
			var a,b byte; if i<len(left)&&!(left[i]>='0'&&left[i]<='9') { a=left[i]; i++ }; if j<len(right)&&!(right[j]>='0'&&right[j]<='9') { b=right[j]; j++ }
			if debianOrder(a)<debianOrder(b) { return -1 }; if debianOrder(a)>debianOrder(b) { return 1 }
		}
		for i<len(left)&&left[i]=='0' { i++ }; for j<len(right)&&right[j]=='0' { j++ }
		startI,startJ:=i,j
		for i<len(left)&&left[i]>='0'&&left[i]<='9' { i++ }; for j<len(right)&&right[j]>='0'&&right[j]<='9' { j++ }
		if i-startI<j-startJ { return -1 }; if i-startI>j-startJ { return 1 }
		if a,b:=left[startI:i],right[startJ:j]; a<b { return -1 } else if a>b { return 1 }
	}
	return 0
}

func collectSystem() (systemInfo,error) {
	host,_:=os.Hostname(); release,err:=os.ReadFile("/etc/os-release"); if err!=nil { return systemInfo{},err }; fields:=map[string]string{}; for _,l:=range strings.Split(string(release),"\n") { k,v,ok:=strings.Cut(l,"="); if ok { fields[k]=strings.Trim(strings.Trim(v,"\""),"'") } }
	kernel,_:=runCommand([]string{"uname","-r"},5*time.Second); arch,_:=runCommand([]string{"uname","-m"},5*time.Second); cores:=effectiveCPUCount(runtime.NumCPU()); ram:=uint64(0); if b,e:=os.ReadFile("/proc/meminfo"); e==nil { for _,l:=range strings.Split(string(b),"\n") { if strings.HasPrefix(l,"MemTotal:") { f:=strings.Fields(l); if len(f)>1 { n,_:=strconv.ParseUint(f[1],10,64); ram=n*1024 } } } }; ram=effectiveMemorySize(ram)
	boot:=bootMillis(); if boot==0 { boot=time.Now().UnixMilli() }
	cpu:=""; if b,e:=os.ReadFile("/proc/cpuinfo"); e==nil { for _,l:=range strings.Split(string(b),"\n") { k,v,ok:=strings.Cut(l,":"); if ok&&(strings.TrimSpace(k)=="model name"||strings.TrimSpace(k)=="Hardware") { cpu=strings.TrimSpace(v); break } } }
	var stat syscall.Statfs_t; diskTotal,diskFree:=uint64(0),uint64(0); if syscall.Statfs("/",&stat)==nil { diskTotal=stat.Blocks*uint64(stat.Bsize); diskFree=stat.Bavail*uint64(stat.Bsize) }
	ips:=[]string{}; if out,e:=runCommand([]string{"ip","-j","address","show","up"},8*time.Second); e==nil { var rows []struct{AddrInfo []struct{Local string `json:"local"`} `json:"addr_info"`}; if json.Unmarshal([]byte(out),&rows)==nil { for _,r:=range rows { for _,a:=range r.AddrInfo { ip:=net.ParseIP(a.Local); if ip!=nil&&!ip.IsLoopback()&&!ip.IsLinkLocalUnicast() { ips=append(ips,a.Local) } } } } }
	if len(ips)>30 { ips=ips[:30] }; return systemInfo{Distro:fields["ID"],Hostname:host,OS:fields["PRETTY_NAME"],Version:fields["VERSION_ID"],Kernel:kernel,Arch:arch,CPU:cpu,Cores:cores,RAM:ram,Boot:boot,DiskName:"/",DiskTotal:diskTotal,DiskFree:diskFree,IPs:ips},nil
}

func capCPUCount(logical int, quota, period int64) int {
	if logical < 1 { logical = 1 }
	if quota <= 0 || period <= 0 { return logical }
	limited := int((quota-1)/period + 1)
	if limited < 1 { limited = 1 }
	if limited < logical { return limited }
	return logical
}

func effectiveCPUCount(logical int) int {
	if logical<1 { logical=1 }
	for _,mount:=range currentCgroupMounts() {
		if mount.version==2 {
			for _,dir:=range cgroupDirs(mount.mountpoint,mount.root,mount.groupPath) {
				data,err:=os.ReadFile(filepath.Join(dir,"cpu.max")); if err!=nil { continue }
				fields:=strings.Fields(string(data)); if len(fields)!=2||fields[0]=="max" { continue }
				quota,e1:=strconv.ParseInt(fields[0],10,64); period,e2:=strconv.ParseInt(fields[1],10,64); if e1==nil&&e2==nil { logical=capCPUCount(logical,quota,period) }
			}
		} else if mount.controllers["cpu"]||mount.controllers["cpuacct"] {
			for _,dir:=range cgroupDirs(mount.mountpoint,mount.root,mount.groupPath) {
				quotaBytes,e1:=os.ReadFile(filepath.Join(dir,"cpu.cfs_quota_us")); periodBytes,e2:=os.ReadFile(filepath.Join(dir,"cpu.cfs_period_us")); if e1!=nil||e2!=nil { continue }
				quota,e1:=strconv.ParseInt(strings.TrimSpace(string(quotaBytes)),10,64); period,e2:=strconv.ParseInt(strings.TrimSpace(string(periodBytes)),10,64); if e1==nil&&e2==nil { logical=capCPUCount(logical,quota,period) }
			}
		}
	}
	return logical
}

func capMemorySize(host, limit uint64) uint64 {
	// Large values commonly mean "unlimited" in cgroup v1.
	if limit==0||limit>=1<<60 { return host }
	if host==0||limit<host { return limit }
	return host
}

func effectiveMemorySize(host uint64) uint64 {
	for _,mount:=range currentCgroupMounts() {
		if mount.version==1&&!mount.controllers["memory"] { continue }
		filename:="memory.max"; if mount.version==1 { filename="memory.limit_in_bytes" }
		for _,dir:=range cgroupDirs(mount.mountpoint,mount.root,mount.groupPath) {
			data,err:=os.ReadFile(filepath.Join(dir,filename)); if err!=nil { continue }
			value:=strings.TrimSpace(string(data)); if value==""||value=="max" { continue }
			limit,err:=strconv.ParseUint(value,10,64); if err==nil { host=capMemorySize(host,limit) }
		}
	}
	return host
}

type cgroupMount struct {
	version int
	root string
	mountpoint string
	groupPath string
	controllers map[string]bool
}

func currentCgroupMounts() []cgroupMount {
	memberships:=map[string]map[string]string{}
	if data,err:=os.ReadFile("/proc/self/cgroup"); err==nil {
		for _,line:=range strings.Split(string(data),"\n") {
			parts:=strings.SplitN(line,":",3); if len(parts)!=3 { continue }
			controllers:=map[string]string{}; for _,controller:=range strings.Split(parts[1],",") { if controller!="" { controllers[controller]=parts[2] } }
			if parts[1]=="" { controllers["unified"]=parts[2] }
			memberships[parts[1]]=controllers
		}
	}
	data,err:=os.ReadFile("/proc/self/mountinfo"); if err!=nil { return nil }
	mounts:=[]cgroupMount{}
	for _,line:=range strings.Split(string(data),"\n") {
		parts:=strings.Split(line," - "); if len(parts)!=2 { continue }
		left,right:=strings.Fields(parts[0]),strings.Fields(parts[1]); if len(left)<6||len(right)<3 { continue }
		root,mountpoint:=unescapeMountInfo(left[3]),unescapeMountInfo(left[4]); fsType:=right[0]; sourceOptions:=strings.Split(right[len(right)-1],",")
		mount:=cgroupMount{root:root,mountpoint:mountpoint,controllers:map[string]bool{}}
		if fsType=="cgroup2" {
			if membership,ok:=memberships[""]["unified"]; ok { mount.version=2; mount.groupPath=membership } else { continue }
		} else if fsType=="cgroup" {
			for _,controller:=range sourceOptions { mount.controllers[controller]=true }
			if len(mount.controllers)==0 { continue }
			membership:=""; found:=false
			for _,controllers:=range memberships { for controller,path:=range controllers { if mount.controllers[controller] { membership=path; found=true; break } }; if found { break } }
			if !found { continue }; mount.version=1; mount.groupPath=membership
		} else { continue }
		mounts=append(mounts,mount)
	}
	return mounts
}

func unescapeMountInfo(value string) string {
	return strings.NewReplacer("\\040"," ","\\011","\t","\\012","\n","\\134","\\").Replace(value)
}

func cgroupDirs(mountpoint,root,groupPath string) []string {
	mountpoint=filepath.Clean(mountpoint); root=filepath.Clean("/"+strings.TrimPrefix(root,"/")); groupPath=filepath.Clean("/"+strings.TrimPrefix(groupPath,"/"))
	if root!="/"&&groupPath!=root&&!strings.HasPrefix(groupPath,root+string(os.PathSeparator)) { return nil }
	relative:=strings.TrimPrefix(strings.TrimPrefix(groupPath,root),string(os.PathSeparator))
	base:=filepath.Join(mountpoint,relative)
	if base!=mountpoint&&!strings.HasPrefix(base,mountpoint+string(os.PathSeparator)) { return nil }
	dirs:=[]string{}
	for dir:=base;;dir=filepath.Dir(dir) { dirs=append(dirs,dir); if dir==mountpoint { break }; parent:=filepath.Dir(dir); if parent==dir||!strings.HasPrefix(parent,mountpoint) { return nil } }
	return dirs
}

func bootChanged(previous, current string) bool {
	return previous != "" && current != "" && previous != current
}

func bootID() string { b,_:=os.ReadFile("/proc/sys/kernel/random/boot_id"); return strings.TrimSpace(string(b)) }
