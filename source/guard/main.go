// Independently installed job admission helper. No network, command execution,
// server-selected paths or keys. All times are UTC milliseconds.
package main

import ("encoding/json";
 "crypto/ed25519"
 "encoding/base64"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "regexp"
 "runtime"
 "strings"
 "time"
)

// guardVersion is reported by "patchplan-guard version" (H-09). packaging/build.py checks the binding.
const guardVersion = "3.3.0"

// JSON names are exact (case-sensitive); strictDecode rejects case variants and duplicates (N-06).
type policy struct {
 Profile string `json:"profile"`
 Device string `json:"device"`
 Channel string `json:"channel"`
 StartUTC *int `json:"startUTC"`
 EndUTC *int `json:"endUTC"`
 AllowPatch bool `json:"allowPatch"`
 AllowPatchAll bool `json:"allowPatchAll"`
 AllowReboot bool `json:"allowReboot"`
 ApprovalKey string `json:"approvalKey"`
 ManifestSHA256 string `json:"manifestSHA256"`
}
type job struct {
 ID string `json:"id"`
 Action string `json:"action"`
 Profile string `json:"profile"`
 Deadline int64 `json:"deadline"`
 Packages []string `json:"packages"`
 Excluded []string `json:"excluded"`
}
var idPattern=regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
func decode(raw []byte, output any) bool { return strictDecode(raw,output,524288)==nil }
func valid(p policy) bool {
 return (p.Profile=="managed" || p.Profile=="restricted") && idPattern.MatchString(p.Device) &&
 (p.Channel=="linux" || p.Channel=="windows-update" || p.Channel=="winget") &&
 p.StartUTC!=nil && p.EndUTC!=nil && *p.StartUTC>=0 && *p.StartUTC<*p.EndUTC && *p.EndUTC<=1440 &&
 (!p.AllowPatchAll || p.AllowPatch) && (!p.AllowReboot || p.Channel!="winget")
}
func message(p policy,j job) []byte {
 return []byte(fmt.Sprintf("patchplan-job-v1\n%s\n%s\n%s\n%s\n%d\n%s\n%s\n",p.Device,p.Channel,j.ID,j.Action,j.Deadline,strings.Join(j.Packages,","),strings.Join(j.Excluded,",")))
}
// Stable process exit codes. Callers must map only known values to public messages.
const (
 admitted = 0
 denied = 1
 policyInvalid = 10
 integrityFailed = 11
 outsideWindow = 12
 expired = 13
 patchDenied = 14
 bulkDenied = 15
 rebootDenied = 16
 approvalRequired = 17
 replayOrRateLimit = 18
 profileMismatch = 19
 invalidJSON = 20
 invalidJob = 21
 invalidPackage = 22
 inputFailed = 23
)
func decision(p policy,j job,now time.Time,dir string) int {
 if !valid(p){return policyInvalid}
 if j.Deadline<=now.UnixMilli()||j.Deadline>now.Add(24*time.Hour).UnixMilli(){return expired}
 m:=now.UTC().Hour()*60+now.UTC().Minute()
 if m<*p.StartUTC||m>=*p.EndUTC{return outsideWindow}
 if !idPattern.MatchString(j.ID){return invalidJob}
 if j.Action=="reboot" {
  if !p.AllowReboot{return rebootDenied}
  if len(j.Packages)+len(j.Excluded)!=0{return invalidJob}
 } else {
  if j.Action!=p.Channel||j.Packages==nil||len(j.Packages)>50||len(j.Excluded)>2500{return invalidJob}
  if !p.AllowPatch{return patchDenied}
  if len(j.Packages)==0&&!p.AllowPatchAll{return bulkDenied}
 }
 for _,list:=range [][]string{j.Packages,j.Excluded}{for _,s:=range list{if !packageNameFor(p.Channel,s){return invalidPackage}}}
 if p.Profile=="restricted" {
  key,e:=base64.StdEncoding.Strict().DecodeString(p.ApprovalKey)
  sig,err:=os.ReadFile(filepath.Join(dir,j.ID+".sig"))
  if e!=nil||err!=nil||len(key)!=ed25519.PublicKeySize||!ed25519.Verify(ed25519.PublicKey(key),message(p,j),sig){return approvalRequired}
 }
 return admitted
}
func authorized(p policy,j job,now time.Time,dir string) bool {return decision(p,j,now,dir)==admitted}
// releaseTrustDir holds release-keys.json. It is separate from the Guard policy directory
// because Inventory-only hosts have no Guard policy but still verify releases locally.
func releaseTrustDir() string {
 if runtime.GOOS=="windows"{return `C:\Program Files\Patchplan Home Release Trust`}
 return "/etc/patchplan-home-release-trust"
}
func guardBase() string {
 if runtime.GOOS=="windows"{return `C:\Program Files\Patchplan Home Guard`}
 return "/etc/patchplan-home-guard"
}
func run() int {
 if len(os.Args)>=2 {
  switch os.Args[1] {
  case "version":
   if len(os.Args)!=2{return denied}
   fmt.Println(guardVersion);return admitted
  case "release-verify","rotation-verify","trust-show":
   return releaseCommand(os.Args[1:],releaseTrustDir(),os.Stdout)
  }
 }
 if len(os.Args)!=3{return denied}
 channel:=os.Args[1]
 base:=guardBase()
 if runtime.GOOS=="windows"{if channel!="windows-update"&&channel!="winget"{return denied}}else if channel!="linux"{return denied}
 path:=filepath.Join(base,channel+".json")
 if !protectedPath(path,false)||!protectedPath(filepath.Join(base,channel+".manifest.json"),false)||!protectedPath(filepath.Join(base,channel),true){return policyInvalid}
 data,e:=os.ReadFile(path)
 var p policy
 if e!=nil||!decode(data,&p)||!valid(p)||p.Channel!=channel{return policyInvalid}
 if !installed(base,p){return integrityFailed}
 switch os.Args[2]{
 case "integrity":return admitted
 case "managed","restricted":if p.Profile==os.Args[2]{return admitted};return profileMismatch
 case "status":
  // Read-only: the policy and integrity checks above have passed. One call replaces separate
  // questions about version, profile and each right; it admits nothing and consumes no authorization.
  out,err:=json.Marshal(statusOf(p));if err!=nil{return denied}
  fmt.Println(string(out));return admitted
 case "admit":
  var j job
  raw,err:=io.ReadAll(io.LimitReader(os.Stdin,524289))
  if err!=nil{return inputFailed}
  if !decode(raw,&j){return invalidJSON}
  if j.Profile!=p.Profile{return profileMismatch}
  return consumeDecision(p,j,time.Now(),filepath.Join(base,channel))
 }
 return denied
}
type localStatus struct {
 Schema int `json:"schema"`
 Guard string `json:"guard"`
 Channel string `json:"channel"`
 Profile string `json:"profile"`
 Patch bool `json:"patch"`
 Bulk bool `json:"bulk"`
 Restart bool `json:"restart"`
}
func statusOf(p policy) localStatus {
 return localStatus{Schema:1,Guard:guardVersion,Channel:p.Channel,Profile:p.Profile,Patch:p.AllowPatch,Bulk:p.AllowPatchAll,Restart:p.AllowReboot}
}
func main(){os.Exit(run())}
