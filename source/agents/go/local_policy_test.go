package main
import (
 "testing"
 "time"
 "net/http"
 "net/http/httptest"
 "encoding/json"
 "path/filepath"
 "os"
)
func TestLocalDenialCodes(t *testing.T){
 yes,no:=true,false
 c:=config{URL:"https://example.invalid",Profile:"managed",AllowPatch:&yes,AllowPatchAll:&no,AllowReboot:&no}
 o:=job{Action:"linux",Packages:[]string{},Deadline:2000}
 if v:=c.localDenial(o,1000);v!="BULK_PATCH_NOT_ALLOWED"{t.Fatal(v)}
 o.Packages=[]string{"bash"};if v:=c.localDenial(o,1000);v!=""{t.Fatal(v)}
 if v:=c.localDenial(o,2000);v!="START_WINDOW_EXPIRED"{t.Fatal(v)}
 o.Action="reboot";o.Packages=nil;if v:=c.localDenial(o,1000);v!="REBOOT_NOT_ALLOWED"{t.Fatal(v)}
 c.Profile="inventory";if v:=c.localDenial(o,1000);v!="LOCAL_POLICY_DENIED"{t.Fatal(v)}
}

func TestLocalProfileMatrix(t *testing.T) {
 yes,no:=true,false
 for _,profile:=range []struct{name string;patch,bulk,reboot *bool; single,all,restart bool}{
  {"inventory",&no,&no,&no,false,false,false},
  {"managed",&yes,&no,&no,true,false,false},
  {"managed",&yes,&yes,&yes,true,true,true},
  {"inventory",&yes,&yes,&yes,false,false,false},
 } {
  c:=config{URL:"https://example.invalid",Profile:profile.name,AllowPatch:profile.patch,AllowPatchAll:profile.bulk,AllowReboot:profile.reboot}
  for _,row:=range []struct{action string;packages []string;allow bool}{
   {"linux",[]string{"bash"},profile.single},{"linux",[]string{},profile.all},{"reboot",nil,profile.restart},
   {"shell",[]string{},false},{"linux",nil,false},{"linux",[]string{"--force"},false},
  } {
   o:=job{Action:row.action,Packages:row.packages,Deadline:2000}
   if (c.localDenial(o,1000)=="")!=row.allow{t.Fatalf("%s %s %v",profile.name,row.action,row.packages)}
   if c.localDenial(o,2000)==""{t.Fatal("expired offer allowed")}
   // N07: what the user has approved gives no right on the host. Fields that do not fit it take the job away.
   named:=map[string]string{};for _,n:=range row.packages{named[n]="x"}
   for _,p:=range []struct{intent string;versions,sources map[string]string;fits bool}{{"latest",nil,named,len(named)>0},{"exact",named,named,len(named)>0},{"all",nil,nil,len(named)==0},{"everything",nil,nil,false}}{
    o.Intent,o.Versions,o.Sources=p.intent,p.versions,p.sources
    if (c.localDenial(o,1000)=="")!=(row.allow&&p.fits&&row.action=="linux"){t.Fatalf("%s %s %v %s",profile.name,row.action,row.packages,p.intent)}
   }
  }
 }
}

func TestDeniedRemoteOfferReportsWithoutMutation(t *testing.T) {
 no,yes:=false,true
 for _,row:=range []struct{name,profile,action,code string;patch,bulk,reboot *bool;packages []string}{
  {"inventory","inventory","linux","LOCAL_POLICY_DENIED",&yes,&yes,&yes,[]string{"bash"}},
  {"bulk","managed","linux","BULK_PATCH_NOT_ALLOWED",&yes,&no,&no,[]string{}},
  {"reboot","managed","reboot","REBOOT_NOT_ALLOWED",&yes,&no,&no,nil},
  {"unknown","managed","shell","LOCAL_POLICY_DENIED",&yes,&yes,&yes,[]string{}},
  {"malformed","managed","linux","LOCAL_POLICY_DENIED",&yes,&yes,&yes,[]string{"--force"}},
 } {
  t.Run(row.name,func(t *testing.T){
   dir:=t.TempDir()
   path:=filepath.Join(dir,"pending.json")
   o:=job{ID:"12345678-1234-1234-1234-123456789012",Action:row.action,Packages:row.packages,Deadline:time.Now().Add(time.Minute).UnixMilli()}
   srv:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    var body map[string]any
    if r.URL.Path!="/api/runner/report"||json.NewDecoder(r.Body).Decode(&body)!=nil||body["state"]!="action"||body["code"]!=row.code{t.Error("wrong report")}
    w.Write([]byte(`{"ok":true}`))
   }))
   defer srv.Close()
   a:=agent{cfg:config{URL:srv.URL,Profile:row.profile,AllowPatch:row.patch,AllowPatchAll:row.bulk,AllowReboot:row.reboot},client:srv.Client()}
   if a.cfg.localDenial(o,time.Now().UnixMilli())!=row.code{t.Fatal("refusing to exercise an offer that may mutate")}
   if err:=a.execute(path,&o);err!=nil{t.Fatal(err)}
   b,err:=os.ReadFile(filepath.Join(dir,"last-result.json"))
   var j journal
   if err!=nil||json.Unmarshal(b,&j)!=nil||j.MutationStarted||j.Result.Code!=row.code{t.Fatal("denial not durably recorded",err)}
  })
 }
}
