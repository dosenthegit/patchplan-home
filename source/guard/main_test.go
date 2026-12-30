package main
import("encoding/json";"fmt";"testing";"time";"crypto/ed25519";"encoding/base64";"os";"path/filepath")
func TestAdmission(t *testing.T){
 start,end:=0,1440
 now:=time.Unix(1800000000,0)
 p:=policy{Device:"12345678-1111-2222-3333-444444444444",Channel:"linux",StartUTC:&start,EndUTC:&end,AllowPatch:true}
 j:=job{ID:"12345678-1111-2222-3333-555555555555",Action:"linux",Deadline:now.UnixMilli()+60000,Packages:[]string{"curl"}}
 d:=t.TempDir()
 if authorized(p,j,now,d){t.Fatal("missing profile")}
 p.Profile="restricted"
 pub,priv,_:=ed25519.GenerateKey(nil);p.ApprovalKey=base64.StdEncoding.EncodeToString(pub)
 if authorized(p,j,now,d){t.Fatal("missing signature")}
 if err:=os.WriteFile(filepath.Join(d,j.ID+".sig"),ed25519.Sign(priv,message(p,j)),0600);err!=nil{t.Fatal(err)}
 changed:=j;changed.Packages=[]string{"bash"}
 if authorized(p,changed,now,d)||authorized(p,j,now.Add(time.Minute),d)||!consume(p,j,now,d)||consume(p,j,now,d){t.Fatal("authorization or replay")}
 p.Profile="managed"
 for _,a:=range []string{"shell","reboot","removal","agent-update","winget"}{changed.Action=a;if authorized(p,changed,now,d){t.Fatal(a)}}
 j.Packages=[]string{};if authorized(p,j,now,d){t.Fatal("bulk")}
}
func TestChangedCode(t *testing.T){
 f:=filepath.Join(t.TempDir(),"file")
 if err:=os.WriteFile(f,[]byte("abc"),0600);err!=nil{t.Fatal(err)}
 pin:="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
 if !matchesFile(f,pin){t.Fatal("valid digest")}
 if err:=os.WriteFile(f,[]byte("abd"),0600);err!=nil{t.Fatal(err)}
 if matchesFile(f,pin){t.Fatal("changed code")}
}

func TestHomeWindowsAdmission(t *testing.T) {
 start,end:=0,1440
 now:=time.Unix(1800000000,0)
 p:=policy{Profile:"managed",Device:"12345678-1111-2222-3333-444444444444",Channel:"windows-update",StartUTC:&start,EndUTC:&end,AllowPatch:true}
 raw:=[]byte(`{"id":"20493be5-c72c-461b-88ac-99753b0e26c1","action":"windows-update","deadline":1,"packages":["KB2267602"],"excluded":[],"profile":"managed"}`)
 var j job
 d:=t.TempDir()
 if !decode(raw,&j)||decision(p,j,now,d)!=expired{t.Fatal("expired Windows fixture")}
 if decode(append([]byte{0xef,0xbb,0xbf},raw...),new(job)){t.Fatal("accepted BOM")}
 j.Deadline=now.UnixMilli()+60000
 if consumeDecision(p,j,now,d)!=admitted||consumeDecision(p,j,now,d)!=replayOrRateLimit{t.Fatal("single KB or replay")}
 j.Packages=nil
 if decision(p,j,now,d)!=invalidJob{t.Fatal("missing packages")}
 j.Packages=[]string{}
 if decision(p,j,now,d)!=bulkDenied{t.Fatal("bulk permission")}
 p.Channel="winget";j.Action="winget";j.Packages=[]string{"Vendor.App"}
 if decision(p,j,now,d)!=admitted{t.Fatal("WinGet")}
 j.Excluded=[]string{"--force"}
 if decision(p,j,now,d)!=invalidPackage{t.Fatal("bad exclusion")}
}

// The independent Guard must deny a validly shaped server offer unless the
// protected local policy permits it. The fixture never launches an OS command.
func TestHomeLocalGuardPermissionMatrix(t *testing.T) {
 start,end:=0,1440
 now:=time.Unix(1800000000,0)
 for _,channel:=range []string{"linux","windows-update","winget"} {
  pkg:="bash";if channel=="windows-update"{pkg="KB1234567"};if channel=="winget"{pkg="Vendor.App"}
  for _,full:=range []bool{false,true} {
   p:=policy{Profile:"managed",Device:"12345678-1111-2222-3333-444444444444",Channel:channel,StartUTC:&start,EndUTC:&end,AllowPatch:true,AllowPatchAll:full,AllowReboot:full&&channel!="winget"}
   d:=t.TempDir()
   j:=job{ID:"12345678-1111-2222-3333-555555555555",Action:channel,Profile:"managed",Deadline:now.Add(time.Minute).UnixMilli(),Packages:[]string{pkg}}
   if consumeDecision(p,j,now,d)!=admitted||consumeDecision(p,j,now,d)!=replayOrRateLimit{t.Fatal(channel,"targeted/replay")}
   j.Packages=[]string{}
   if (decision(p,j,now,d)==admitted)!=full{t.Fatal(channel,"bulk")}
   j.Action="reboot"
   if (decision(p,j,now,d)==admitted)!=(full&&channel!="winget"){t.Fatal(channel,"restart")}
   j.Action=channel;j.Packages=[]string{"--force"}
   if decision(p,j,now,d)!=invalidPackage{t.Fatal(channel,"malformed")}
   j.Action="shell";j.Packages=[]string{}
   if decision(p,j,now,d)!=invalidJob{t.Fatal(channel,"unexpected action")}
   p.Profile="inventory";j.Action=channel;j.Packages=[]string{pkg}
   if decision(p,j,now,d)!=policyInvalid{t.Fatal(channel,"inventory profile")}
  }
 }
}

// The status call only describes the local policy. It must never grow a field by accident and
// must not write replay state.
func TestStatusIsTheLocalPolicy(t *testing.T) {
 for _,p:=range []policy{{Channel:"linux",Profile:"managed",AllowPatch:true},{Channel:"windows-update",Profile:"restricted",AllowPatch:true,AllowPatchAll:true,AllowReboot:true},{Channel:"winget",Profile:"managed"}} {
  raw,err:=json.Marshal(statusOf(p));if err!=nil{t.Fatal(err)}
  want:=fmt.Sprintf(`{"schema":1,"guard":%q,"channel":%q,"profile":%q,"patch":%t,"bulk":%t,"restart":%t}`,guardVersion,p.Channel,p.Profile,p.AllowPatch,p.AllowPatchAll,p.AllowReboot)
  if string(raw)!=want{t.Fatalf("%s",raw)}
 }
}
